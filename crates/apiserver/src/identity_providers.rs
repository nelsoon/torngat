//! An organization's identity providers (#557, R3-8c): their records, and how often they change. The
//! platform's are the same, in an [`Owner`] and with routes of their own
//! ([`crate::platform::identity_providers`]).
//!
//! In the keyspace `iam`: a provider's record, `orgs/<org>/providers/<name>`; after its delete,
//! `gone/orgs/<org>/providers/<name>` ([`Gone`]), so that its name is never another provider's in
//! that organization; the sealed secret of its web client, `orgs/<org>/providersecrets/<uid>`
//! ([`torngat_seam::provider_secret`]), which the controller program writes; and
//! `orgs/<org>/providerchange` ([`LastChange`]), when the organization last recorded or deleted one. Every create and delete writes that last key on the condition that it is
//! as the request read it, so they come one after the other, and what a create checked of the other
//! providers (their number, their issuers) still holds when it is made.
//!
//! No route here fetches anything from a provider but [`set_web_client_secret`], which asks for the
//! document as a sign-in does, no more often. What a change costs is a fetch later on: new keys
//! for a new record or a new generation. So each of these is held to one a minute
//! ([`BETWEEN_CHANGES`]), by times that are in the store: a restart or another leader forgets
//! nothing.

use std::fmt;
use std::sync::{Arc, OnceLock};

use axum::extract::{Extension, Path, State};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::identity::{
    DisableIdentityProvider, EnableIdentityProvider, IdentityProvider, IdentityProviderError,
    IdentityProviderSpec, IdentityProviderStatus, MAX_PROVIDERS_PER_ORGANIZATION,
    SetWebClientSecret, WebClientSecret,
};
use torngat_api::tenancy::State as Life;
use torngat_api::view::{Empty, IdentityProviderView};
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{EMERGENCY_PROVIDER, Principal};
use torngat_seam::provider_secret::{self, ProviderSecretRecord, Text};
use torngat_seam::{OpError, ProviderAt};
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::auth::proof::one_failed;
use crate::crud::{
    At, CAS_RETRIES, Change, Input, NewStatus, Params, invalid, new_object, retry_wait,
    update_object,
};
use crate::custom_roles::as_read;
use crate::emergency_account;
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, OrEmpty, body, in_own_task, last_segment, name, now,
    page, query, resource_path, store_key,
};
use crate::merge::Update;
use crate::platform::state;
use crate::revision::{check_etag, etag};
use crate::role_bindings::none_names;
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::{
    Body, Resolved, log_change, refuse_for_the_platform_s, transact_within, unreadable, write_at,
};
use crate::tokens::SignIn;
use crate::tokens::code::awaited;
use crate::{ApiError, AppState};

/// Whose providers: an organization, or the platform; and where the store has them.
#[derive(Debug, Clone)]
pub(crate) struct Owner {
    scope: Scope,
    /// The records are below it, by name.
    providers: Prefix,
    /// What is left of the deleted ones ([`Gone`]), by name.
    gone: Prefix,
    /// [`LastChange`].
    last_change: Key,
}

impl Owner {
    /// With its keys, in the order of the fields. A handler gets them from its own file, by a call of
    /// its own: so the scan of what each side of the API touches
    /// (`crates/torngatd/tests/store_sides.rs`) sees whose they are.
    pub(crate) fn new(scope: Scope, (providers, gone, last_change): (Prefix, Prefix, Key)) -> Self {
        Self {
            scope,
            providers,
            gone,
            last_change,
        }
    }

    /// Its provider called `provider`.
    pub(crate) fn provider(self, provider: &str) -> Result<ProviderName, ApiError> {
        let name = name("identity provider", provider)?;
        Ok(ProviderName { owner: self, name })
    }
}

/// As in a path: `orgs/acme`, `platform`.
impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.scope.segments().join("/"))
    }
}

/// A provider by whose it is and its own name.
#[derive(Debug, Clone)]
pub(crate) struct ProviderName {
    owner: Owner,
    name: Name,
}

impl ProviderName {
    fn path(&self) -> String {
        resource_path(&self.owner.scope, "identityProviders", &self.name)
    }

    fn key(&self) -> Result<Key, ApiError> {
        below(&self.owner.providers, &self.name)
    }

    fn gone_key(&self) -> Result<Key, ApiError> {
        below(&self.owner.gone, &self.name)
    }

    /// Where its record is.
    fn at(&self) -> Result<At, ApiError> {
        Ok(At {
            key: self.key()?,
            path: self.path(),
        })
    }
}

fn below(prefix: &Prefix, n: &Name) -> Result<Key, ApiError> {
    Key::try_from(format!("{}/{n}", prefix.as_str())).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The keys of an organization's providers ([`Owner::new`]), each written out from the keyspace on:
/// the scan of what a program may touch (`crates/torngatd/tests/store_sides.rs`) reads them here, and
/// takes one it cannot read for the whole keyspace.
fn keys(org: &Name) -> Result<(Prefix, Prefix, Key), ApiError> {
    let org = org.as_str();
    Ok((
        (&store_key("iam", &["orgs", org, "providers"])?).into(),
        (&store_key("iam", &["gone", "orgs", org, "providers"])?).into(),
        store_key("iam", &["orgs", org, "providerchange"])?,
    ))
}

/// In what a request writes: the organization as its decision saw it, or the platform. Each write of
/// a provider puts its owner's state key again, which moves its revision, but for a stop while the
/// platform's state cannot be read.
#[derive(Debug, Clone)]
pub(crate) enum Within {
    Organization(Resolved),
    /// `by`: what the request writes with. `stops`: the write only stops a provider
    /// ([`state::write`]).
    Platform {
        by: Authorized,
        stops: bool,
    },
    /// An organization that the operator's request names, as it was read with this state key: active,
    /// at this revision.
    Named {
        by: Authorized,
        of: Scope,
        uid: Uuid,
        at: u64,
    },
}

impl Within {
    fn organization(authorized: &Authorized) -> Result<Self, ApiError> {
        Ok(Self::Organization(authorized.within()?.put_again()))
    }

    /// What the request writes with.
    fn by(&self) -> &Authorized {
        match self {
            Self::Organization(within) => &within.by,
            Self::Platform { by, .. } | Self::Named { by, .. } => by,
        }
    }
}

/// Writes `operations` on `conditions`, in what `within` says ([`transact_within`]).
pub(crate) async fn write_in(
    within: &Within,
    conditions: Vec<Condition>,
    mut operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    match within {
        Within::Organization(within) => transact_within(within, conditions, operations).await,
        Within::Platform { by, stops } => state::write(by, *stops, conditions, operations).await,
        Within::Named { by, of, uid, at } => {
            operations.push(state_as(of, *uid, Life::Active)?);
            write_at(by, of, Some(*at), conditions, operations).await
        }
    }
}

/// Writes `value` over what `key` held at `revision`, as [`write_in`] does.
async fn put(
    within: &Within,
    key: Key,
    value: Vec<u8>,
    revision: u64,
) -> Result<Result<u64, StoreError>, ApiError> {
    let read = Condition::Revision {
        key: key.clone(),
        revision,
    };
    let put = Operation::Put { key, value };
    let done = write_in(within, vec![read], vec![put]).await?;
    Ok(done.map_err(one_failed))
}

/// The shortest time between two changes that throw a provider's keys away, and between two creates
/// or deletes of an organization's providers. With it, an organization cannot keep one of the fetch
/// places taken alone (`torngat_oidc`).
const BETWEEN_CHANGES: Duration = Duration::MINUTE;

impl From<IdentityProviderError> for ApiError {
    fn from(e: IdentityProviderError) -> Self {
        invalid(e)
    }
}

// ---------- what is stored beside the records ----------

/// What is left of a deleted provider. Its key is what counts: the name is taken for ever, also when
/// the value does not decode.
///
/// At-rest format, version 1: `{"v":1,"uid":"<uuid>","gone":"<RFC 3339>"}`, without `uid` when the
/// record could not be read.
#[derive(Debug, Serialize)]
struct Gone {
    v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    gone: OffsetDateTime,
}

/// When an owner last recorded or deleted a provider.
///
/// At-rest format, version 1, JSON with no other field: `{"v":1,"time":"<RFC 3339>"}`. A value of
/// another version or shape is refused.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LastChange {
    v: u32,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
}

/// The version of both formats.
const VERSION: u32 = 1;

impl LastChange {
    fn decode(value: &[u8]) -> Option<Self> {
        // serde would read an array too, as the fields in their order.
        let object = value.starts_with(b"{");
        let read = object.then(|| serde_json::from_slice::<Self>(value).ok());
        read.flatten().filter(|c| c.v == VERSION)
    }
}

// ---------- how often ----------

/// The seconds from `now` until [`BETWEEN_CHANGES`] after `last` is over; `None`: it is. Each
/// controller goes by its own clock, so `last` can be ahead of `now`: the one that led before had a
/// clock that is ahead of this one's, or this one's was set back. Ahead by a minute or more, it
/// holds nothing back: a clock that was an hour ahead would for an hour. Ahead by less, the wait is
/// under two minutes in all, and never said to be longer than one.
fn wait(last: OffsetDateTime, now: OffsetDateTime) -> Option<u64> {
    let since = now - last;
    let left = (BETWEEN_CHANGES - since).min(BETWEEN_CHANGES);
    (since.abs() < BETWEEN_CHANGES).then_some(left.as_seconds_f64().ceil() as u64)
}

/// The turn of a create or a delete of a provider of `owner`, written `within`: the condition that
/// no other was made since this read, and the write that says it was made now. Refused while the last
/// one is less than [`BETWEEN_CHANGES`] ago. When it was cannot be read: it counts as now, and is
/// written so, so that it is over in a minute.
async fn turn(
    st: &AppState,
    within: &Within,
    owner: &Owner,
) -> Result<(Condition, Operation), ApiError> {
    let key = owner.last_change.clone();
    let time = now();
    let condition = match st.seam.get(&key).await? {
        None => Condition::Absent { key: key.clone() },
        Some(v) => {
            let last = match LastChange::decode(&v.value) {
                Some(last) => last.time,
                None => {
                    // It logs it.
                    let _ = unreadable(key.as_str(), "another version, or it does not decode");
                    let now = serde_json::to_vec(&LastChange { v: VERSION, time })?;
                    put(within, key.clone(), now, v.revision).await??;
                    time
                }
            };
            if let Some(wait) = wait(last, time) {
                let why = format!(
                    "{owner} recorded or deleted an identity provider less than a minute ago"
                );
                return Err(ApiError::TooSoon { why, wait });
            }
            Condition::Revision {
                key: key.clone(),
                revision: v.revision,
            }
        }
    };
    let value = serde_json::to_vec(&LastChange { v: VERSION, time })?;
    Ok((condition, Operation::Put { key, value }))
}

/// What the status becomes with a change from `old` to `new`: the keys' next generation if it
/// throws them away. That is refused within [`BETWEEN_CHANGES`] of the last time, but for a change
/// that leaves the provider disabled: that is the emergency stop. It opens no way past the limit: a
/// disabled provider's keys are never fetched, and as each such change moves the time too, a
/// provider is enabled a minute after the last one at the earliest. Nor does it fill the store: it
/// writes the provider's one record over, as any other change does, and none of those is limited.
fn status_after(
    what: &str,
    old: &IdentityProvider,
    new: &IdentityProviderSpec,
    now: OffsetDateTime,
) -> Result<IdentityProviderStatus, ApiError> {
    if !old.spec.renews_keys(new) {
        return Ok(old.status.clone());
    }
    let waits = old.status.keys_time.and_then(|last| wait(last, now));
    if let Some(wait) = waits.filter(|_| !new.disabled) {
        let why = format!(
            "{what}: its keys were thrown away less than a minute ago, by a change of ca, disabled \
             or keys_generation (it can be disabled at any time)"
        );
        return Err(ApiError::TooSoon { why, wait });
    }
    let next = old.status.keys_generation.checked_add(1).ok_or_else(|| {
        ApiError::FailedPrecondition(format!("{what}: its keys have no next generation"))
    })?;
    Ok(IdentityProviderStatus {
        keys_generation: next,
        keys_time: Some(now),
    })
}

/// How far ahead of this server's clock a request may set `tokens_not_before`: once for a provider
/// whose clock is ahead and once for ours.
const NOT_BEFORE_AHEAD: Duration = Duration::seconds(2 * torngat_oidc::LEEWAY.whole_seconds());

/// Refuses to set `tokens_not_before` to a time so far ahead of `now` that nobody could sign in
/// until then. Not in `validate()`, which a stored record must pass too ([`record`]).
pub(crate) fn not_ahead(
    tokens_not_before: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    if tokens_not_before.is_some_and(|at| at - now > NOT_BEFORE_AHEAD) {
        return Err(invalid(format!(
            "tokens_not_before must be at most {} seconds later than the server's time: until then \
             nobody could sign in",
            NOT_BEFORE_AHEAD.whole_seconds()
        )));
    }
    Ok(())
}

// ---------- the routes ----------

/// The record of the provider `p`. One that cannot be read, is another one's, has no uid or no next
/// generation of its keys, or has a spec that no provider can have is `503`, in the log, never
/// "none". So a stricter `validate()` in a later version makes records already stored unreadable:
/// it must come with what is done with those.
fn record(st: &AppState, p: &ProviderName, v: Versioned) -> Result<IdentityProvider, ApiError> {
    let Some(mut read) = whole_record(&p.owner.scope, p.name.as_str(), &v.value) else {
        let why = "it does not decode, is another provider's, or no provider can have its values";
        return Err(unreadable(&p.path(), why));
    };
    read.metadata.etag = Some(etag(st.cluster, v.revision));
    Ok(read)
}

/// What of a provider's record can be used ([`record`]). The gate reads them with it too
/// ([`crate::load`]).
pub(crate) use torngat_seam::record::identity_provider as whole_record;

/// The uid of the provider `name`, for something new to name it, read as `record` (`None`: it cannot be
/// read). One that is disabled is refused: nothing new comes to depend on it, so that it can be
/// deleted.
pub(crate) fn uid_to_name(
    name: impl fmt::Display,
    record: Option<&IdentityProvider>,
) -> Result<Uuid, ApiError> {
    let why = match record {
        None => "has a record that cannot be read",
        Some(p) if p.spec.disabled => "is disabled",
        Some(p) => return Ok(p.metadata.uid),
    };
    let why = format!("identity provider {name} {why}");
    Err(ApiError::FailedPrecondition(why))
}

pub(crate) fn no_such_provider(name: impl fmt::Display) -> ApiError {
    invalid(format!("there is no identity provider {name}"))
}

/// [`uid_to_name`] of the provider `name` of `org` as it is now, and the condition that its record is
/// still the same.
pub(crate) async fn nameable(
    st: &AppState,
    org: &Name,
    name: &Name,
) -> Result<(Uuid, Condition), ApiError> {
    let p = organization(org, keys(org)?).provider(name.as_str())?;
    let key = p.key()?;
    let found = st.seam.get(&key).await?;
    let found = found.ok_or_else(|| no_such_provider(name))?;
    let record = whole_record(&p.owner.scope, name.as_str(), &found.value);
    let uid = uid_to_name(name, record.as_ref())?;
    Ok((uid, as_read(key, found.revision)))
}

/// The provider of `owner` whose record is at `key`.
fn at_key(owner: &Owner, key: &Key) -> Result<ProviderName, ApiError> {
    owner.clone().provider(last_segment(key))
}

/// A spec that a provider can be given: `validate()`, and a `ca` that is a certificate.
pub(crate) fn usable(spec: &IdentityProviderSpec) -> Result<(), ApiError> {
    spec.validate()?;
    let certificate = |pem: &str| {
        let certs = torngat_pki::pem_certs(pem.as_bytes()).ok()?;
        torngat_pki::spki_der(certs.first()?).ok()
    };
    match spec.trusted_certificate() {
        Some(pem) if certificate(pem).is_none() => Err(IdentityProviderError::Certificate.into()),
        _ => Ok(()),
    }
}

fn organization(org: &Name, keys: (Prefix, Prefix, Key)) -> Owner {
    Owner::new(Scope::Organization { org: org.clone() }, keys)
}

// The providers of an organization are read also while it is being deleted. One that is gone has none
// ([`Authorized::there`]), though their records may still be stored.

pub async fn list_identity_providers(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<IdentityProviderView>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    list_of(&st, &organization(&org, keys(&org)?), q).await
}

/// The providers of `owner`.
pub(crate) async fn list_of(
    st: &AppState,
    owner: &Owner,
    q: ListQuery,
) -> Result<Show<ListResponse<IdentityProviderView>>, ApiError> {
    let key = |n: &Name| below(&owner.providers, n);
    let found = page(st, q, &owner.providers, key).await?;
    let mut found = found.map(|(key, v)| {
        Ok(IdentityProviderView::from(record(
            st,
            &at_key(owner, &key)?,
            v,
        )?))
    })?;
    for view in found.items_mut() {
        say_secret(st, view).await?;
    }
    Ok(Show(found.page()))
}

/// Where the secret of a provider's web client is.
pub(crate) fn secret_key(org: &Name, provider: Uuid) -> Result<Key, ApiError> {
    provider_secret::key(org, provider).map_err(|e| ApiError::Internal(e.to_string()))
}

/// `provider` as it is answered: with what there is of its client's secret.
pub(crate) async fn shown(
    st: &AppState,
    provider: IdentityProvider,
) -> Result<IdentityProviderView, ApiError> {
    let mut view = IdentityProviderView::from(provider);
    say_secret(st, &mut view).await?;
    Ok(view)
}

/// Says in `view` what there is of its client's secret, never the secret. An organization's alone has
/// one.
async fn say_secret(st: &AppState, view: &mut IdentityProviderView) -> Result<(), ApiError> {
    let Scope::Organization { org } = &view.metadata.scope else {
        return Ok(());
    };
    let key = secret_key(org, view.metadata.uid)?;
    let Some(stored) = st.seam.get(&key).await? else {
        return Ok(());
    };
    let record = ProviderSecretRecord::decode(&stored.value);
    if record.is_none() {
        // It logs it.
        let _ = unreadable(key.as_str(), "another version, or it does not decode");
    }
    let usable = record.as_ref().is_some_and(|r| r.is_for(&view.spec));
    view.status.web_client_secret = Some(match usable {
        true => WebClientSecret::Set,
        false => WebClientSecret::Unusable,
    });
    view.status.web_client_secret_set_time = record.map(|r| r.set_time);
    Ok(())
}

/// `provider` as the answer to a change of it, which is made by now: without what there is of its
/// client's secret when that cannot be read, as an error would say that nothing was done.
pub(crate) async fn shown_changed(
    st: &AppState,
    provider: IdentityProvider,
) -> IdentityProviderView {
    match shown(st, provider.clone()).await {
        Ok(view) => view,
        Err(error) => {
            let (scope, name) = (&provider.metadata.scope, &provider.metadata.name);
            tracing::warn!(?scope, %name, %error,
                "an identity provider was changed, and what there is of its client secret not read");
            provider.into()
        }
    }
}

pub async fn get_identity_provider(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, provider)): Path<(String, String)>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&provider)?;
    authorized.there()?;
    get(&st, &p).await
}

/// The provider `p` as it is.
pub(crate) async fn get(
    st: &AppState,
    p: &ProviderName,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let found = record(st, p, p.at()?.find(st).await?)?;
    shown(st, found).await.map(Show)
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateIdentityProviderQuery {
    pub(crate) identity_provider_id: String,
}

pub async fn create_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateIdentityProviderQuery>,
    b: Body<Input<IdentityProviderSpec>>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&q.identity_provider_id)?;
    let input = to_create(b)?;
    let within = Within::organization(&authorized)?;
    in_own_task(async move { create_in(&st, &by, within, p, input).await }).await
}

/// The body of a create, checked.
pub(crate) fn to_create(
    b: Body<Input<IdentityProviderSpec>>,
) -> Result<Input<IdentityProviderSpec>, ApiError> {
    let input = body(b)?;
    usable(&input.spec)?;
    not_ahead(input.spec.tokens_not_before, now())?;
    Ok(input)
}

/// What a write does to a provider: its record then, on what, and by what. Written as it is, or with
/// more in the same transaction ([`write_in`]).
#[derive(Debug)]
pub(crate) struct Planned {
    pub(crate) record: IdentityProvider,
    pub(crate) conditions: Vec<Condition>,
    /// None when the record stays as it is.
    pub(crate) operations: Vec<Operation>,
    /// For the log.
    change: &'static str,
}

impl Planned {
    /// Logs that it was made, or may have been.
    pub(crate) fn log(&self, by: &Principal, done: &Result<u64, StoreError>) {
        if !self.operations.is_empty() {
            let m = &self.record.metadata;
            let what = resource_path(&m.scope, "identityProviders", &m.name);
            log_change(by, KIND, &what, m.uid, self.change, done);
        }
    }
}

/// The record of the new provider `p`.
async fn new_provider(
    st: &AppState,
    within: &Within,
    p: &ProviderName,
    input: Input<IdentityProviderSpec>,
) -> Result<Planned, ApiError> {
    if let Scope::Organization { org } = &p.owner.scope {
        refuse_for_the_platform_s(
            org,
            "it has no identity provider of its own, the people in it are the platform's",
        )?;
        if p.name.as_str() == EMERGENCY_PROVIDER {
            return Err(invalid(format!(
                "no identity provider is named {EMERGENCY_PROVIDER}: it stands for the organization's \
                 emergency account"
            )));
        }
    }
    let status = IdentityProviderStatus {
        keys_generation: 1,
        keys_time: Some(now()),
    };
    let object = (p.owner.scope.clone(), p.name.clone(), Uuid::now_v7());
    let record: IdentityProvider = new_object(object, input, status)?;
    let way_in = way_in(st, within, &p.owner).await?;

    // The turn is read before the other providers: none is made or deleted between the two that its
    // condition does not see. Its refusal comes last: waiting does not help against the others.
    let turn = turn(st, within, &p.owner).await;
    has_room(st, p, &record.spec.issuer).await?;
    let (turn, take_turn) = turn?;
    let (key, gone) = (p.key()?, p.gone_key()?);
    let mut conditions = vec![
        Condition::Absent { key: key.clone() },
        Condition::Absent { key: gone },
        turn,
    ];
    conditions.extend(way_in);
    let value = serde_json::to_vec(&record)?;
    let operations = vec![Operation::Put { key, value }, take_turn];
    Ok(Planned {
        record,
        conditions,
        operations,
        change: "created",
    })
}

/// Refuses a new provider of an organization whose emergency account does not open. The condition that no
/// code blocked it since; for the platform's there is none.
async fn way_in(
    st: &AppState,
    within: &Within,
    owner: &Owner,
) -> Result<Option<Condition>, ApiError> {
    let Scope::Organization { org } = &owner.scope else {
        return Ok(None);
    };
    match emergency_account::comes_first(st, org).await {
        Ok(as_read) => Ok(Some(as_read)),
        Err(refused) => {
            // An organization that is gone, or made again, since the request was let in is told as that.
            within.by().decide_again().await?;
            Err(refused)
        }
    }
}

/// Records the provider `p`.
pub(crate) async fn create_in(
    st: &AppState,
    by: &Principal,
    within: Within,
    p: ProviderName,
    input: Input<IdentityProviderSpec>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let new = new_provider(st, &within, &p, input).await?;
    let done = write_in(&within, new.conditions.clone(), new.operations.clone()).await?;
    new.log(by, &done);
    let mut obj = new.record;
    match done {
        Ok(revision) => {
            obj.metadata.etag = Some(etag(st.cluster, revision));
            Ok(Show(obj.into()))
        }
        Err(StoreError::ConditionFailed { .. }) => {
            way_in(st, &within, &p.owner).await?;
            has_room(st, &p, &obj.spec.issuer).await?;
            Err(changed_meanwhile(&p.owner))
        }
        Err(e) => Err(e.into()),
    }
}

/// What the log calls a provider.
const KIND: &str = "identity provider";
/// And what it says of one that is enabled.
const ENABLED: &str = "changed, enabled";

fn changed_meanwhile(owner: &Owner) -> ApiError {
    ApiError::Aborted(format!(
        "the identity providers of {owner} changed: read them again"
    ))
}

/// How many of an owner's providers are listed: one more than there can be, so a list cut there is
/// full.
const LISTED: usize = MAX_PROVIDERS_PER_ORGANIZATION + 1;

/// [`record`], for a request that needs every record of the owner to be readable.
fn readable(st: &AppState, p: &ProviderName, v: Versioned) -> Result<IdentityProvider, ApiError> {
    record(st, p, v).map_err(|_| {
        let why = format!("the record of {} cannot be read: delete it first", p.path());
        ApiError::FailedPrecondition(why)
    })
}

/// Refuses a new provider `p` of `issuer` for what its owner has: one of that name, now or before,
/// one of that issuer, or as many as it can have.
async fn has_room(st: &AppState, p: &ProviderName, issuer: &str) -> Result<(), ApiError> {
    let what = p.path();
    let rows = st.seam.list(&p.owner.providers, None, LISTED).await?;
    if rows.iter().any(|(k, _)| last_segment(k) == p.name.as_str()) {
        return Err(ApiError::AlreadyExists(what));
    }
    if st.seam.get(&p.gone_key()?).await?.is_some() {
        return Err(ApiError::NameTaken(format!(
            "{what} was deleted: its name cannot be used again"
        )));
    }
    let count = rows.len();
    for (key, v) in rows {
        let other = at_key(&p.owner, &key)?;
        let what = other.path();
        let read = readable(st, &other, v)?;
        if read.spec.issuer == issuer {
            let why = format!("{what} has this issuer already");
            return Err(ApiError::NameTaken(why));
        }
    }
    if count >= MAX_PROVIDERS_PER_ORGANIZATION {
        let whose = match p.owner.scope {
            Scope::Platform => "the platform",
            _ => "an organization",
        };
        return Err(ApiError::FailedPrecondition(format!(
            "{whose} has at most {MAX_PROVIDERS_PER_ORGANIZATION} identity providers"
        )));
    }
    Ok(())
}

pub async fn update_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, provider)): Path<(String, String)>,
    b: Body<Update<IdentityProviderSpec>>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&provider)?;
    let upd = body(b)?;
    let within = Within::organization(&authorized)?;
    in_own_task(async move { update_in(&st, &by, within, p, upd).await }).await
}

/// Changes the provider `p`, but for `disabled`.
pub(crate) async fn update_in(
    st: &AppState,
    by: &Principal,
    within: Within,
    p: ProviderName,
    upd: Update<IdentityProviderSpec>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let at = p.at()?;
    let what = at.path.clone();
    let has_etag = upd.etag().is_some();
    // Every attempt is on the same object ([`update_object`]).
    let uid = OnceLock::new();
    let read = |v| {
        let old = record(st, &p, v)?;
        uid.get_or_init(|| old.metadata.uid);
        Ok(old)
    };
    let check = async |old: IdentityProvider, new: IdentityProviderSpec| {
        old.spec.validate_change(&new)?;
        usable(&new)?;
        // One that is stored holds back no other change.
        if new.tokens_not_before != old.spec.tokens_not_before {
            not_ahead(new.tokens_not_before, now())?;
        }
        // An older copy, sent late, would take back a sign-out or bring back an older `ca`.
        if !has_etag {
            return Err(ApiError::FailedPrecondition(format!(
                "{what}: a change of the spec needs the metadata.etag that it was read with"
            )));
        }
        if new.disabled != old.spec.disabled {
            return Err(invalid(format!(
                "a change of the spec does not change disabled: use {what}{DISABLE} or \
                 {what}{ENABLE}"
            )));
        }
        status_after(&what, &old, &new, now()).map(NewStatus)
    };
    let write = async |c: Change<IdentityProvider>| {
        let done = put(&within, c.key, c.value, c.revision).await?;
        let uid = uid.get().copied().unwrap_or_default();
        log_change(by, KIND, &what, uid, "changed", &done);
        Ok(done)
    };
    let show = async |p: IdentityProvider| shown(st, p).await;
    let changed = update_object(st, at, upd, (within.by(), show), read, check, write).await?;
    Ok(Show(shown_changed(st, changed.0).await))
}

/// The custom method that stops a provider: `{provider}:disable`.
pub(crate) const DISABLE: &str = ":disable";
/// The custom method that starts it again: `{provider}:enable`.
pub(crate) const ENABLE: &str = ":enable";

/// `POST /v1/orgs/{org}/identityProviders/{provider}:disable`.
pub(crate) async fn disable_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(provider)): Extension<Target>,
    b: OrEmpty<DisableIdentityProvider>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let org = name("organization", &org)?;
    let (p, set) = to_disable(organization(&org, keys(&org)?), &provider, b)?;
    let within = Within::organization(&authorized)?;
    in_own_task(async move { set_disabled(&st, &by, within, p, set).await }).await
}

/// `POST /v1/orgs/{org}/identityProviders/{provider}:enable`.
pub(crate) async fn enable_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(provider)): Extension<Target>,
    b: Body<EnableIdentityProvider>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let org = name("organization", &org)?;
    let (p, set) = to_enable(organization(&org, keys(&org)?), &provider, b)?;
    let within = Within::organization(&authorized)?;
    in_own_task(async move { set_disabled(&st, &by, within, p, set).await }).await
}

/// What a change of `disabled` asks for.
pub(crate) enum Set {
    /// `acknowledged`: also when it is the caller's own provider.
    Disabled { acknowledged: bool },
    /// Enabled, if the provider is still as this names it.
    Enabled(Etag),
}

/// The provider `name` of `owner` that a `:disable` stops. An empty body is `{}`.
pub(crate) fn to_disable(
    owner: Owner,
    name: &str,
    OrEmpty(b): OrEmpty<DisableIdentityProvider>,
) -> Result<(ProviderName, Set), ApiError> {
    let DisableIdentityProvider {
        acknowledge_lock_out: acknowledged,
    } = body(b)?;
    Ok((owner.provider(name)?, Set::Disabled { acknowledged }))
}

/// The provider `name` of `owner` that a `:enable` starts, and the etag to enable it at.
pub(crate) fn to_enable(
    owner: Owner,
    name: &str,
    b: Body<EnableIdentityProvider>,
) -> Result<(ProviderName, Set), ApiError> {
    let etag = body(b)?.etag.ok_or_else(|| {
        ApiError::FailedPrecondition(format!(
            "{owner}/identityProviders/{name}{ENABLE} needs the metadata.etag that the provider was \
             read with"
        ))
    })?;
    Ok((owner.provider(name)?, Set::Enabled(etag)))
}

/// Changes `disabled` of the provider `p` as `set` says, and nothing else. It is disabled whatever it is
/// by now, but by who signed in with it only once they acknowledged that (#557). Beside its owner's
/// state key, nothing but its own record is read before the write, and no other field of it is checked
/// for a stop, beyond what makes the record readable ([`whole_record`]). The answer also says what
/// there is of its client's secret, if that can be read ([`shown_changed`]). A stop always writes, also
/// on a provider that is disabled already: the new version refuses an enable whose etag was read before
/// it.
pub(crate) async fn set_disabled(
    st: &AppState,
    by: &Principal,
    within: Within,
    p: ProviderName,
    set: Set,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let at = p.at()?;
    // Each change of a provider moves its owner's state key too: a try that meets one is decided
    // again by the write itself, and only its own record is read again here.
    let (disabled, acknowledged, etag_sent, change) = match &set {
        Set::Disabled { acknowledged } => (true, *acknowledged, None, "changed, disabled"),
        // It locks nobody out.
        Set::Enabled(etag) => (false, true, Some(etag), ENABLED),
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = at.find(st).await?;
        check_etag(st.cluster, etag_sent, &cur)?;
        let revision = cur.revision;
        let mut new = record(st, &p, cur)?;
        if !acknowledged && signed_in_with(by, &new) {
            return Err(ApiError::WouldLockOut(format!(
                "you signed in with {}: disabling it locks you out, and everyone else of it. To do \
                 it all the same, send acknowledge_lock_out (disable --acknowledge-lock-out)",
                at.path
            )));
        }
        if !disabled && !new.spec.disabled {
            return shown(st, new).await.map(Show);
        }
        set_to(&at.path, &mut new, disabled)?;
        let (key, value) = (at.key.clone(), serde_json::to_vec(&new)?);
        let done = put(&within, key, value, revision).await?;
        log_change(by, KIND, &at.path, new.metadata.uid, change, &done);
        match done {
            Ok(revision) => {
                new.metadata.etag = Some(etag(st.cluster, revision));
                return Ok(Show(shown_changed(st, new).await));
            }
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::Aborted(format!("{} changed: try again", at.path)))
}

/// Sets `disabled` in the record `new` of `what`, to store it: its keys are thrown away if that
/// changes it.
fn set_to(what: &str, new: &mut IdentityProvider, disabled: bool) -> Result<(), ApiError> {
    if new.spec.disabled != disabled {
        let old = new.clone();
        new.spec.disabled = disabled;
        new.status = status_after(what, &old, &new.spec, now())?;
        new.metadata.generation += 1;
    }
    new.metadata.update_time = Some(now());
    new.metadata.etag = None;
    Ok(())
}

/// The custom method that gives the secret of a provider's `web_client_id`:
/// `{provider}:setWebClientSecret`.
pub(crate) const SET_SECRET: &str = ":setWebClientSecret";
/// The custom method that takes it away again: `{provider}:removeWebClientSecret`.
pub(crate) const REMOVE_SECRET: &str = ":removeWebClientSecret";

/// `POST /v1/orgs/{org}/identityProviders/{provider}:setWebClientSecret`.
pub(crate) async fn set_web_client_secret(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(provider)): Extension<Target>,
    b: Body<SetWebClientSecret>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let SetWebClientSecret {
        client_secret,
        etag,
    } = body(b)?;
    let secret = to_seal(client_secret)?;
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&provider)?;
    let within = authorized.within()?;
    in_own_task(async move { set_secret(&st, &within, &org, &p, (secret, etag)).await }).await
}

/// `sent` as a secret, erased from memory when it is dropped. The refusal shows nothing of it.
fn to_seal(sent: String) -> Result<Arc<Text>, ApiError> {
    let sent = Zeroizing::new(sent);
    let bad = || invalid(format!("client_secret is not {}", SetWebClientSecret::WHAT));
    if !SetWebClientSecret::takes(&sent) {
        return Err(bad());
    }
    Text::new(sent).map(Arc::new).map_err(|_| bad())
}

/// Has the secret sealed for the provider `p` as it is now. Not tried again on another record: its `ca`
/// or its `web_client_id` can be somebody else's by then.
async fn set_secret(
    st: &AppState,
    within: &Resolved,
    org: &Name,
    p: &ProviderName,
    (secret, etag): (Arc<Text>, Option<Etag>),
) -> Result<Show<IdentityProviderView>, ApiError> {
    let cur = p.at()?.find(st).await?;
    check_etag(st.cluster, etag.as_ref(), &cur)?;
    let at = ProviderAt {
        organization: org.clone(),
        provider: p.name.clone(),
        revision: cur.revision,
    };
    let what = p.path();
    let found = record(st, p, cur)?;
    if found.spec.web_client_id.is_none() {
        return Err(ApiError::FailedPrecondition(format!(
            "{what} has no web_client_id: a client secret is that client's"
        )));
    }
    // Nothing is fetched from one that is disabled, nor where administrators' keys alone are taken:
    // whether it takes a secret shows at the first sign-in then.
    let tokens = within.by.tokens().filter(|_| !found.spec.disabled);
    if let Some(tokens) = tokens
        && !takes_a_secret(tokens, within.uid, &found).await?
    {
        return Err(ApiError::FailedPrecondition(format!(
            "{what} does not say that it takes a client secret in the form of a request, and it is \
             sent in no other way: its description needs a token_endpoint, an https address on port \
             443, and client_secret_post among its token_endpoint_auth_methods_supported. If the \
             provider says so by now, change keys_generation to have its description read again"
        )));
    }
    let by = within.by.principal();
    let name = by.name().to_string();
    let ask = |proof| st.seam.seal_provider_secret(&at, &secret, &name, proof);
    let done = of_the_store(within.by.operate(ask).await?)?;
    log_change(
        by,
        KIND,
        &what,
        found.metadata.uid,
        "given a client secret",
        &done,
    );
    done?;
    Ok(Show(shown_changed(st, found).await))
}

/// What the store answered an operation, for the log; the outer error is the operation's own refusal.
fn of_the_store<T>(done: Result<T, OpError>) -> Result<Result<T, StoreError>, ApiError> {
    match done {
        Ok(done) => Ok(Ok(done)),
        Err(OpError::Store(e)) => Ok(Err(e)),
        Err(e) => Err(e.into()),
    }
}

/// Whether `provider` takes a code with a client's secret in the one way it is sent
/// ([`torngat_oidc::KeySet::exchanges_codes`]), by its own document, which is waited for: a new
/// provider's first request asks for it.
async fn takes_a_secret(
    tokens: &SignIn,
    organization: Uuid,
    provider: &IdentityProvider,
) -> Result<bool, ApiError> {
    let asked = awaited(|| tokens.takes_a_secret(organization, provider));
    asked.await.ok_or(ApiError::ProviderUnread)
}

/// `POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret`. A freeze does not keep it:
/// it takes away and gives nothing.
pub(crate) async fn remove_web_client_secret(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(provider)): Extension<Target>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&provider)?;
    let within = authorized.within()?;
    in_own_task(async move {
        let found = record(&st, &p, p.at()?.find(&st).await?)?;
        let uid = found.metadata.uid;
        let key = secret_key(&org, uid)?;
        if st.seam.get(&key).await?.is_some() {
            let done = transact_within(&within, vec![], vec![Operation::Delete { key }]).await?;
            let by = within.by.principal();
            log_change(
                by,
                KIND,
                &p.path(),
                uid,
                "relieved of its client secret",
                &done,
            );
            done?;
        }
        Ok(Show(shown_changed(&st, found).await))
    })
    .await
}

/// The provider `name` of `org` as the operator's request wants it, so that a user of it can sign in:
/// the one there is, enabled if `sent` names it as it is, or, when there is none, a new one of `spec`
/// ([`crate::platform::administrators`]). The rules are those of the organization's own requests.
///
/// Refused while the record of any of its providers cannot be read: that keeps every user out.
pub(crate) async fn to_sign_in(
    st: &AppState,
    within: &Within,
    (org, name): (&Name, &Name),
    spec: Option<&IdentityProviderSpec>,
    sent: Option<&Etag>,
) -> Result<Planned, ApiError> {
    let p = organization(org, keys(org)?).provider(name.as_str())?;
    let what = p.path();
    let mut found = None;
    for (key, v) in st.seam.list(&p.owner.providers, None, LISTED).await? {
        let other = at_key(&p.owner, &key)?;
        let record = readable(st, &other, v.clone())?;
        if other.name == p.name {
            found = Some((key, v, record));
        }
    }
    let Some((key, cur, mut record)) = found else {
        let spec = spec.ok_or_else(|| no_such_provider(name))?.clone();
        return new_provider(st, within, &p, Input::of(spec)).await;
    };
    let disabled = record.spec.disabled;
    let differs = |asked: &IdentityProviderSpec| {
        let asked = asked.clone();
        IdentityProviderSpec { disabled, ..asked } != record.spec
    };
    if spec.is_some_and(differs) {
        return Err(ApiError::NameTaken(format!(
            "{what} is there and is not as identity_provider says: leave identity_provider out to \
             use the one there is"
        )));
    }
    let mut operations = Vec::new();
    if disabled {
        if sent.is_none() {
            return Err(ApiError::FailedPrecondition(format!(
                "{what} is disabled: to enable it, send its metadata.etag as identity_provider_etag"
            )));
        }
        check_etag(st.cluster, sent, &cur)?;
        set_to(&what, &mut record, false)?;
        let (key, value) = (key.clone(), serde_json::to_vec(&record)?);
        operations.push(Operation::Put { key, value });
    }
    Ok(Planned {
        record,
        conditions: vec![as_read(key, cur.revision)],
        operations,
        change: ENABLED,
    })
}

/// Whether `by` is a person of the provider `p`: by its uid, as another can have its name.
fn signed_in_with(by: &Principal, p: &IdentityProvider) -> bool {
    matches!(by, Principal::User(person) if person.provider_uid == p.metadata.uid)
}

pub async fn delete_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, provider)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let org = name("organization", &org)?;
    let p = organization(&org, keys(&org)?).provider(&provider)?;
    let q = query(q)?;
    let within = Within::organization(&authorized)?;
    in_own_task(async move { delete(&st, &by, within, p, q).await }).await
}

/// Deletes the provider `p`, if it can be deleted as it is now.
pub(crate) async fn delete(
    st: &AppState,
    by: &Principal,
    within: Within,
    p: ProviderName,
    q: DeleteQuery,
) -> Result<Show<Empty>, ApiError> {
    let found = to_delete(st, &within, &p, q).await?;
    delete_in(by, within, p, found).await
}

/// A provider as a delete read it.
struct Found {
    revision: u64,
    /// `None`: its record cannot be read.
    uid: Option<Uuid>,
    /// Whose client secret goes with it: by the uid alone, which a record that cannot be read may say.
    secret_of: Option<Uuid>,
    turn: (Condition, Operation),
}

/// Reads the provider `p` to delete. Only a disabled one is deleted: nobody signs in with it any
/// more, and nothing new can come to depend on it; and only once no role binding names it
/// ([`none_names`]) and no deny rule is about somebody of it ([`crate::deny_rules::none_names`]).
/// One whose record cannot be read is deleted when the request names that very record by its etag,
/// which the refusal of one without gives: nothing else shows it. Role bindings do not hold that
/// back, as such a record keeps every user of its owner out; they give nothing after it. A
/// deny rule does: after the delete it would be about nobody. As only an administrator's key acts
/// there then, that key deletes the rule first, and it is made again for the next provider.
async fn to_delete(
    st: &AppState,
    within: &Within,
    p: &ProviderName,
    q: DeleteQuery,
) -> Result<Found, ApiError> {
    let at = p.at()?;
    let named = q.etag.is_some();
    let cur = at.find_for_delete(st, q).await?;
    let (revision, what) = (cur.revision, at.path);
    let secret_of = torngat_seam::record::uid(&cur.value);
    let uid = match record(st, p, cur) {
        Ok(old) if old.spec.disabled => Some(old.metadata.uid),
        Ok(_) => {
            return Err(ApiError::FailedPrecondition(format!(
                "{what} is not disabled: disable it first, then delete it"
            )));
        }
        Err(_) if named => None,
        Err(_) => {
            return Err(ApiError::FailedPrecondition(format!(
                "the record of {what} cannot be read: to delete it all the same, send the etag {}",
                etag(st.cluster, revision).0
            )));
        }
    };
    let turn = turn(st, within, &p.owner).await?;
    // The platform has no deny rules, and an organization's are never about one of the platform's.
    if let Scope::Organization { org } = &p.owner.scope {
        crate::deny_rules::none_names(st, org, &p.name, &p.path()).await?;
    }
    if let Some(uid) = uid {
        none_names(st, &p.owner.scope, uid, &p.path()).await?;
    }
    Ok(Found {
        revision,
        uid,
        secret_of,
        turn,
    })
}

/// Deletes the provider `p` as it was `found`.
async fn delete_in(
    by: &Principal,
    within: Within,
    p: ProviderName,
    found: Found,
) -> Result<Show<Empty>, ApiError> {
    let key = p.key()?;
    let (turn, take_turn) = found.turn;
    let gone = Gone {
        v: VERSION,
        uid: found.uid,
        gone: now(),
    };
    let as_read = Condition::Revision {
        key: key.clone(),
        revision: found.revision,
    };
    let mut writes = vec![
        Operation::Delete { key },
        Operation::Put {
            key: p.gone_key()?,
            value: serde_json::to_vec(&gone)?,
        },
        take_turn,
    ];
    // Also one that was given since the provider was read: that does not change the provider.
    if let (Scope::Organization { org }, Some(uid)) = (&p.owner.scope, found.secret_of) {
        let key = secret_key(org, uid)?;
        writes.push(Operation::Delete { key });
    }
    let done = write_in(&within, vec![as_read, turn], writes).await?;
    let (uid, change) = match found.uid {
        Some(uid) => (uid, "deleted"),
        None => (Uuid::nil(), "with an unreadable record deleted"),
    };
    log_change(by, KIND, &p.path(), uid, change, &done);
    match done {
        Ok(_) => Ok(Show(Empty {})),
        Err(StoreError::ConditionFailed { .. }) => Err(changed_meanwhile(&p.owner)),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// 2026-12-14T10:00:00Z
    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap()
    }

    /// Version 1 of both formats, byte for byte. Added, never edited.
    #[test]
    fn the_identity_provider_small_formats_known_answer() {
        let gone = Gone {
            v: VERSION,
            uid: "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b".parse().ok(),
            gone: at(),
        };
        assert_eq!(
            serde_json::to_string(&gone).unwrap(),
            r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","gone":"2026-12-14T10:00:00Z"}"#
        );
        let unread = Gone { uid: None, ..gone };
        assert_eq!(
            serde_json::to_string(&unread).unwrap(),
            r#"{"v":1,"gone":"2026-12-14T10:00:00Z"}"#
        );
        let bytes = r#"{"v":1,"time":"2026-12-14T10:00:00Z"}"#;
        let last = LastChange {
            v: VERSION,
            time: at(),
        };
        assert_eq!(serde_json::to_string(&last).unwrap(), bytes);
        assert_eq!(LastChange::decode(bytes.as_bytes()), Some(last));
        for bad in [
            r#"{"v":2,"time":"2026-12-14T10:00:00Z"}"#,
            r#"{"time":"2026-12-14T10:00:00Z"}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"time":null}"#,
            r#"{"v":1,"time":"2026-12-14T10:00:00Z","more":1}"#,
            r#"[1,"2026-12-14T10:00:00Z"]"#,
            "",
        ] {
            assert_eq!(LastChange::decode(bad.as_bytes()), None, "{bad}");
        }
    }

    /// Two minutes ahead, and not a moment more; any time that is past, or none.
    #[test]
    fn a_sign_out_is_set_two_minutes_ahead_at_most() {
        let ahead = |by: Duration| not_ahead(Some(at() + by), at());
        assert!(not_ahead(None, at()).is_ok());
        assert!(not_ahead(Some(OffsetDateTime::UNIX_EPOCH), at()).is_ok());
        assert!(ahead(Duration::seconds(120)).is_ok());
        let over = ahead(Duration::seconds(120) + Duration::NANOSECOND);
        assert!(
            matches!(over, Err(ApiError::InvalidArgument(_))),
            "{over:?}"
        );
    }

    /// A minute from the last change, also by a clock that is behind the one that wrote it; never
    /// two, however wrong that clock was, and never said to be more than one.
    #[test]
    fn a_change_waits_for_a_minute_after_the_last_and_never_for_two() {
        let after = |ms: i64| wait(at(), at() + Duration::milliseconds(ms));
        assert_eq!(after(0), Some(60));
        assert_eq!(after(1), Some(60));
        assert_eq!(after(1_000), Some(59));
        assert_eq!(after(59_999), Some(1));
        assert_eq!(after(60_000), None);
        assert_eq!(after(3_600_000), None);
        assert_eq!(after(-30_000), Some(60));
        assert_eq!(after(-59_999), Some(60));
        assert_eq!(after(-60_000), None);
        assert_eq!(after(-3_600_000_000), None);
    }
}

#[cfg(all(test, feature = "test-util"))]
mod race_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use serde_json::json;
    use torngat_store::Precondition;

    use super::*;
    use crate::tenancy::race_tests::{Meanwhile, change_state};
    use crate::tenancy::resolve;

    /// The provider `idp` of `org`.
    fn idp(org: &str) -> ProviderName {
        let org = Name::new(org).unwrap();
        let keys = keys(&org).unwrap();
        organization(&org, keys).provider("idp").unwrap()
    }

    /// `of` as it is now, for a write in it.
    async fn within(st: &AppState, of: &Scope) -> Within {
        Within::Organization(resolve(st, of).await.unwrap().put_again())
    }

    /// A create, a change and a delete of a provider on an organization read before a write made
    /// since to its state key: made while it is the same one and active, and otherwise refused with
    /// nothing written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_provider_is_written_only_in_the_organization_the_request_saw() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
        let by = crate::testing::principal();
        let spec = |disabled: bool| {
            json!({"spec": {"issuer": "https://idp.example", "audiences": ["torngat"],
                            "disabled": disabled}})
        };
        let stored = async || {
            let all = Prefix::new("iam", []).unwrap();
            store.list(&all, None, 1000).await.unwrap()
        };
        let changes = [
            Meanwhile::Nothing,
            Meanwhile::PutBack,
            Meanwhile::DeleteBegan,
            Meanwhile::Deleted,
            Meanwhile::MadeAgain,
            Meanwhile::Unreadable,
        ];
        for (i, change) in changes.into_iter().enumerate() {
            for call in ["create", "update", "delete"] {
                let org = format!("{call}{i}");
                crate::testing::write_project(&store, &org, "web").await;
                crate::testing::open_emergency_account(&store, &org).await;
                let of = idp(&org).owner.scope;
                let uid = resolve(&st, &of).await.unwrap().uid;
                let within = within(&st, &of).await;
                let create = async |within: Within| {
                    let input = serde_json::from_value(spec(true)).unwrap();
                    create_in(&st, &by, within, idp(&org), input).await
                };
                let mut read = None;
                if call != "create" {
                    // By a request of its own.
                    let made = create(self::within(&st, &of).await).await.unwrap();
                    read = made.0.metadata.etag;
                    // The minute after it is over.
                    let last = idp(&org).owner.last_change;
                    store.delete(last, Precondition::None).await.unwrap();
                }
                let q = DeleteQuery { etag: None };
                let found = match call {
                    "delete" => to_delete(&st, &within, &idp(&org), q).await.ok(),
                    _ => None,
                };
                let before = stored().await;
                change_state(&st, &of, uid, change).await;
                let done = match call {
                    "create" => create(within).await.map(drop),
                    "update" => {
                        let mut upd = spec(true);
                        upd["spec"]["max_token_age_seconds"] = json!(600);
                        upd["etag"] = json!(read);
                        let upd = serde_json::from_value(upd).unwrap();
                        update_in(&st, &by, within, idp(&org), upd).await.map(drop)
                    }
                    _ => {
                        let found = found.unwrap();
                        let done = delete_in(&by, within, idp(&org), found).await;
                        done.map(drop)
                    }
                };
                let as_wanted = matches!(
                    (change, &done),
                    (Meanwhile::Nothing | Meanwhile::PutBack, Ok(()))
                        | (Meanwhile::DeleteBegan, Err(ApiError::FailedPrecondition(_)))
                        | (Meanwhile::Deleted, Err(ApiError::NotFound(_)))
                        | (Meanwhile::MadeAgain, Err(ApiError::Aborted(_)))
                        | (Meanwhile::Unreadable, Err(ApiError::PermissionUnchecked))
                );
                assert!(as_wanted, "{call} {change:?}: {done:?}");
                assert_eq!(stored().await != before, done.is_ok(), "{call} {change:?}");
            }
        }
        store.shutdown().await.unwrap();
    }

    /// #557: who stops a provider without the acknowledgement: refused to a person of it, an operator
    /// for one of the platform's; not to a person of another provider of its name, to a service
    /// account, whatever its uid, or to an administrator's key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_a_person_of_the_provider_is_asked() {
        use crate::testing::{self, operator, person, service_account};
        let dir = tempfile::TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        testing::open_emergency_account(&store, "acme").await;
        let of_platform = crate::platform::identity_providers::keys().unwrap();
        let of_platform = Owner::new(Scope::Platform, of_platform).provider("idp");
        for (side, p) in [
            (crate::routes::Side::Tenant, idp("acme")),
            (crate::routes::Side::Platform, of_platform.unwrap()),
        ] {
            let st = testing::state_of(side, &store, dir.path());
            let on_platform = p.owner.scope == Scope::Platform;
            let let_in = async || crate::auth::proof::let_in(&st, &Scope::Platform).await;
            let within = async || match on_platform {
                false => within(&st, &p.owner.scope).await,
                true => Within::Platform {
                    by: let_in().await.unwrap(),
                    stops: true,
                },
            };
            let key = testing::principal();
            let spec = json!({"spec": {"issuer": "https://idp.example", "audiences": ["torngat"]}});
            let spec = serde_json::from_value(spec).unwrap();
            let made = create_in(&st, &key, within().await, p.clone(), spec).await;
            let uid = made.unwrap().0.metadata.uid.as_u128();
            let person = if on_platform { operator } else { person };
            let stop = async |by: &Principal, acknowledged: bool| {
                let set = Set::Disabled { acknowledged };
                set_disabled(&st, by, within().await, p.clone(), set).await
            };
            let refused = stop(&person(uid, "ann"), false).await;
            assert!(
                matches!(refused, Err(ApiError::WouldLockOut(_))),
                "{refused:?}"
            );
            for (by, acknowledged) in [
                (person(uid, "ann"), true),
                (person(uid + 1, "ann"), false),
                (service_account(uid), false),
                (key, false),
            ] {
                let done = stop(&by, acknowledged).await.unwrap();
                assert!(done.0.spec.disabled, "{by:?}");
            }
        }
        store.shutdown().await.unwrap();
    }

    /// A provider written, or another one recorded or deleted, between a delete's reading and its
    /// write: the delete is refused and nothing is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_is_of_what_it_read() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
        let by = crate::testing::principal();
        crate::testing::write_project(&store, "acme", "web").await;
        crate::testing::open_emergency_account(&store, "acme").await;
        let p = idp("acme");
        let within = async || within(&st, &p.owner.scope).await;
        let input = json!({"spec": {"issuer": "https://idp.example", "audiences": ["torngat"],
                                    "disabled": true}});
        let input = serde_json::from_value(input).unwrap();
        let made = create_in(&st, &by, within().await, p.clone(), input).await;
        let _made = made.unwrap();
        let last = p.owner.last_change.clone();
        let long_ago = serde_json::to_vec(&LastChange {
            v: VERSION,
            time: now() - BETWEEN_CHANGES,
        });
        let long_ago = long_ago.unwrap();
        let put = async |key: &Key, value: &[u8]| {
            let put = store.put(key.clone(), value.to_vec(), Precondition::None);
            put.await.unwrap();
        };
        put(&last, &long_ago).await;
        let key = p.key().unwrap();
        for meanwhile in [Some(&key), Some(&last), None] {
            let within = within().await;
            let q = DeleteQuery { etag: None };
            let found = to_delete(&st, &within, &p, q).await.unwrap();
            if let Some(key) = meanwhile {
                let same = store.get(key).await.unwrap().unwrap().value;
                put(key, &same).await;
            }
            let done = delete_in(&by, within, p.clone(), found).await;
            let left = store.get(&key).await.unwrap();
            let gone = store.get(&p.gone_key().unwrap()).await.unwrap();
            let refused = meanwhile.is_some();
            assert_eq!(matches!(done, Err(ApiError::Aborted(_))), refused);
            assert_eq!((left.is_some(), gone.is_none()), (refused, refused));
        }
        store.shutdown().await.unwrap();
    }
}
