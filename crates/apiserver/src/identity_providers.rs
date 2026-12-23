//! An organization's identity providers (#557, R3-8c): their records, and how often they change.
//!
//! In the keyspace `iam`: a provider's record, `orgs/<org>/providers/<name>`; after its delete,
//! `gone/orgs/<org>/providers/<name>` ([`Gone`]), so that its name is never another provider's in
//! that organization; and `orgs/<org>/providerchange` ([`LastChange`]), when the organization last
//! recorded or deleted one. Every create and delete writes that last key on the condition that it is
//! as the request read it, so they come one after the other, and what a create checked of the other
//! providers (their number, their issuers) still holds when it is made.
//!
//! No route here fetches anything from a provider. What a change costs is a fetch later on: new keys
//! for a new record or a new generation. So each of these is held to one a minute
//! ([`BETWEEN_CHANGES`]), by times that are in the store: a restart or another leader forgets
//! nothing.

use std::sync::{Mutex, OnceLock, PoisonError};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, FromRequest, Path, Request, State};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::identity::{
    DisableIdentityProvider, EnableIdentityProvider, IdentityProvider, IdentityProviderError,
    IdentityProviderSpec, IdentityProviderStatus, MAX_PROVIDERS_PER_ORGANIZATION,
};
use torngat_api::view::{Empty, IdentityProviderView};
use torngat_api::{Etag, Name, Scope};
use torngat_iam::Principal;
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{At, Input, NewStatus, Params, invalid, new_object, update_object};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, last_segment, name, now, page, query,
    resource_path, store_key,
};
use crate::merge::Update;
use crate::revision::etag;
use crate::tenancy::{Body, Resolved, log_change, put_within, transact_within, unreadable};
use crate::{ApiError, AppState};

/// A provider by its organization's name and its own.
#[derive(Clone)]
struct ProviderName {
    org: Name,
    name: Name,
}

impl ProviderName {
    fn parse(org: &str, provider: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            name: name("identity provider", provider)?,
        })
    }

    fn scope(&self) -> Scope {
        let org = self.org.clone();
        Scope::Organization { org }
    }

    fn path(&self) -> String {
        resource_path(&self.scope(), "identityProviders", &self.name)
    }
}

// The keys, each written out from the keyspace on: the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`) reads them here, and takes one it cannot read for the
// whole keyspace.

fn providers(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "providers"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn provider_key(org: &Name, n: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "providers", n.as_str()])
}

fn gone_key(p: &ProviderName) -> Result<Key, ApiError> {
    let (org, n) = (p.org.as_str(), p.name.as_str());
    store_key("iam", &["gone", "orgs", org, "providers", n])
}

fn last_change_key(org: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "providerchange"])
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

/// When an organization last recorded or deleted a provider.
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

/// The turn of a create or a delete of a provider of `org`, resolved as `within`: the condition that
/// no other was made since this read, and the write that says it was made now. Refused while the last
/// one is less than [`BETWEEN_CHANGES`] ago. When it was cannot be read: it counts as now, and is
/// written so, so that it is over in a minute.
async fn turn(
    st: &AppState,
    within: &Resolved,
    org: &Name,
) -> Result<(Condition, Operation), ApiError> {
    let key = last_change_key(org)?;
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
                    put_within(within, key.clone(), now, v.revision).await??;
                    time
                }
            };
            if let Some(wait) = wait(last, time) {
                let why = format!(
                    "orgs/{org} recorded or deleted an identity provider less than a minute ago"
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

/// How far ahead of this server's clock a request may set `tokens_not_before`: twice
/// `torngat_oidc::LEEWAY`, once for a provider whose clock is ahead and once for ours. To be derived
/// from it when this crate uses that one (#557 R3-8d2).
const NOT_BEFORE_AHEAD: Duration = Duration::minutes(2);

/// Refuses to set `tokens_not_before` to a time so far ahead of `now` that nobody could sign in
/// until then. Not in `validate()`, which a stored record must pass too ([`record`]).
fn not_ahead(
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
    let Some(mut read) = whole_record(&p.scope(), p.name.as_str(), &v.value) else {
        let why = "it does not decode, is another provider's, or no provider can have its values";
        return Err(unreadable(&p.path(), why));
    };
    read.metadata.etag = Some(etag(st.cluster, v.revision));
    Ok(read)
}

/// `value` as the record of the provider `name` of `of`, an organization or the platform; `None`:
/// it is none that can be used ([`record`]). The gate reads them with it too ([`crate::load`]).
pub(crate) fn whole_record(of: &Scope, name: &str, value: &[u8]) -> Option<IdentityProvider> {
    // Serde alone reads a list too, as the fields in their order, and takes `disabled` for false when
    // it is not there: right for a request, not for a record, where it is the emergency stop.
    let stored: serde_json::Value = serde_json::from_slice(value).ok()?;
    stored.pointer("/spec/disabled")?;
    let read: IdentityProvider = serde_json::from_slice(value).ok()?;
    let m = &read.metadata;
    let its_own = m.scope == *of && m.name.as_str() == name && !m.uid.is_nil();
    let can_be = read.status.keys_generation < u64::MAX && read.spec.validate().is_ok();
    (its_own && can_be).then_some(read)
}

/// Where the record of the provider `p` is.
fn at(p: &ProviderName) -> Result<At, ApiError> {
    Ok(At {
        key: provider_key(&p.org, &p.name)?,
        path: p.path(),
    })
}

/// The provider of `org` whose record is at `key`.
fn at_key(org: &Name, key: &Key) -> Result<ProviderName, ApiError> {
    Ok(ProviderName {
        org: org.clone(),
        name: name("identity provider", last_segment(key))?,
    })
}

/// A spec that a provider can be given: `validate()`, and a `ca` that is a certificate.
fn usable(spec: &IdentityProviderSpec) -> Result<(), ApiError> {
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
    let key = |n: &Name| provider_key(&org, n);
    let (rows, next_page_token) = page(&st, q, &providers(&org)?, key).await?;
    let items = rows
        .into_iter()
        .map(|(key, v)| Ok(record(&st, &at_key(&org, &key)?, v)?.into()))
        .collect::<Result<_, ApiError>>()?;
    Ok(Show(ListResponse {
        items,
        next_page_token,
    }))
}

pub async fn get_identity_provider(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, provider)): Path<(String, String)>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let p = ProviderName::parse(&org, &provider)?;
    authorized.there()?;
    let at = at(&p)?;
    record(&st, &p, at.find(&st).await?).map(|r| Show(r.into()))
}

#[derive(Debug, Deserialize)]
pub struct CreateIdentityProviderQuery {
    identity_provider_id: String,
}

pub async fn create_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateIdentityProviderQuery>,
    b: Body<Input<IdentityProviderSpec>>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let p = ProviderName::parse(&org, &query(q)?.identity_provider_id)?;
    let input = body(b)?;
    usable(&input.spec)?;
    not_ahead(input.spec.tokens_not_before, now())?;
    let within = authorized.within()?;
    in_own_task(async move { create_in(&st, &by, within, p, input).await }).await
}

/// The rest of [`create_identity_provider`], in its organization as resolved.
async fn create_in(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    p: ProviderName,
    input: Input<IdentityProviderSpec>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    refuse_for_the_platform_s(
        &p.org,
        "it has no identity provider of its own, the people in it are the platform's",
    )?;
    let what = p.path();
    let status = IdentityProviderStatus {
        keys_generation: 1,
        keys_time: Some(now()),
    };
    let object = (p.scope(), p.name.clone(), Uuid::now_v7());
    let mut obj: IdentityProvider = new_object(object, input, status)?;
    let issuer = &obj.spec.issuer;

    // The turn is read before the other providers: none is made or deleted between the two that its
    // condition does not see. Its refusal comes last: waiting does not help against the others.
    let turn = turn(st, &within, &p.org).await;
    has_room(st, &p, issuer).await?;
    let (turn, take_turn) = turn?;
    let (key, gone) = (provider_key(&p.org, &p.name)?, gone_key(&p)?);
    let conditions = vec![
        Condition::Absent { key: key.clone() },
        Condition::Absent { key: gone },
        turn,
    ];
    let value = serde_json::to_vec(&obj)?;
    let writes = vec![Operation::Put { key, value }, take_turn];
    let done = transact_within(&within.put_again(), conditions, writes).await?;
    log_change(by, KIND, &what, obj.metadata.uid, "created", &done);
    match done {
        Ok(revision) => {
            obj.metadata.etag = Some(etag(st.cluster, revision));
            Ok(Show(obj.into()))
        }
        Err(StoreError::ConditionFailed { .. }) => {
            has_room(st, &p, issuer).await?;
            Err(changed_meanwhile(&p.org))
        }
        Err(e) => Err(e.into()),
    }
}

/// What the log calls a provider.
const KIND: &str = "identity provider";

fn changed_meanwhile(org: &Name) -> ApiError {
    ApiError::Aborted(format!(
        "the identity providers of orgs/{org} changed: read them again"
    ))
}

/// Refuses a new provider `p` of `issuer` for what its organization has: one of that name, now or before, one
/// of that issuer, or as many as it can have.
async fn has_room(st: &AppState, p: &ProviderName, issuer: &str) -> Result<(), ApiError> {
    let what = p.path();
    let prefix = providers(&p.org)?;
    // One more than there can be: a list cut there is full.
    let most = MAX_PROVIDERS_PER_ORGANIZATION + 1;
    let rows = st.seam.list(&prefix, None, most).await?;
    if rows.iter().any(|(k, _)| last_segment(k) == p.name.as_str()) {
        return Err(ApiError::AlreadyExists(what));
    }
    if st.seam.get(&gone_key(p)?).await?.is_some() {
        return Err(ApiError::NameTaken(format!(
            "{what} was deleted: its name cannot be used again"
        )));
    }
    let count = rows.len();
    for (key, v) in rows {
        let other = at_key(&p.org, &key)?;
        let what = other.path();
        let Ok(read) = record(st, &other, v) else {
            let why = format!("the record of {what} cannot be read: delete it first");
            return Err(ApiError::FailedPrecondition(why));
        };
        if read.spec.issuer == issuer {
            let why = format!("{what} has this issuer already");
            return Err(ApiError::NameTaken(why));
        }
    }
    if count >= MAX_PROVIDERS_PER_ORGANIZATION {
        return Err(ApiError::FailedPrecondition(format!(
            "an organization has at most {MAX_PROVIDERS_PER_ORGANIZATION} identity providers"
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
    let p = ProviderName::parse(&org, &provider)?;
    let upd = body(b)?;
    let within = authorized.within()?;
    in_own_task(async move { update_in(&st, &by, within, p, upd).await }).await
}

/// The rest of [`update_identity_provider`], in its organization as resolved.
async fn update_in(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    p: ProviderName,
    upd: Update<IdentityProviderSpec>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let at = at(&p)?;
    let what = at.path.clone();
    let has_etag = upd.etag().is_some();
    // Every attempt is on the same object ([`update_object`]), whose spec another change may have
    // altered since: what the log says of the change is of the last attempt.
    let (uid, change) = (OnceLock::new(), Mutex::new(""));
    let change = || change.lock().unwrap_or_else(PoisonError::into_inner);
    let read = |v| {
        let old = record(st, &p, v)?;
        uid.get_or_init(|| old.metadata.uid);
        // Of the labels alone, unless the check says more.
        *change() = "changed";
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
        match (old.spec.disabled, new.disabled) {
            (false, true) => *change() = "changed, disabled",
            (true, false) => *change() = "changed, enabled",
            _ => {}
        }
        status_after(&what, &old, &new, now()).map(NewStatus)
    };
    let write = async |key: Key, value: Vec<u8>, revision: u64| {
        let within = within.clone().put_again();
        let done = put_within(&within, key, value, revision).await?;
        let uid = uid.get().copied().unwrap_or_default();
        let change = *change();
        log_change(by, KIND, &what, uid, change, &done);
        Ok(done)
    };
    let changed = update_object(st, at, upd, read, check, write).await;
    changed.map(Into::into)
}

/// The custom method that stops a provider: `{provider}:disable`.
pub(crate) const DISABLE: &str = ":disable";
/// The custom method that starts it again: `{provider}:enable`.
pub(crate) const ENABLE: &str = ":enable";

/// `POST /v1/orgs/{org}/identityProviders/{provider}`: `{provider}:disable`
/// ([`DisableIdentityProvider`]) or `{provider}:enable` ([`EnableIdentityProvider`]).
pub(crate) async fn post_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, path)): Path<(String, String)>,
    req: Request,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let (provider, start) = if let Some(provider) = path.strip_suffix(DISABLE) {
        // Not asked for until somebody can sign in through a provider (#557 R3-8d2).
        let DisableIdentityProvider {
            acknowledge_lock_out: _,
        } = stop_body(&st, req).await?;
        (provider, None)
    } else if let Some(provider) = path.strip_suffix(ENABLE) {
        let sent: EnableIdentityProvider = body(Json::from_request(req, &st).await)?;
        let etag = sent.etag.ok_or_else(|| {
            ApiError::FailedPrecondition(format!(
                "orgs/{org}/identityProviders/{path} needs the metadata.etag that the provider was \
                 read with"
            ))
        })?;
        (provider, Some(etag))
    } else {
        return Err(ApiError::NotFound("resource".into()));
    };
    let p = ProviderName::parse(&org, provider)?;
    let within = authorized.within()?;
    in_own_task(async move { set_disabled(&st, &by, within, p, start).await }).await
}

/// The body of a stop. An empty one, whatever its content type, is `{}`: a stop needs to say nothing.
async fn stop_body(st: &AppState, req: Request) -> Result<DisableIdentityProvider, ApiError> {
    let (head, sent) = req.into_parts();
    // With the request's extensions: the bound on a body's size is one of them.
    let mut whole = Request::new(sent);
    *whole.extensions_mut() = head.extensions.clone();
    let sent = Bytes::from_request(whole, st).await;
    let sent = body(sent.map(Json).map_err(Into::into))?;
    if sent.is_empty() {
        return Ok(DisableIdentityProvider::default());
    }
    body(Json::from_request(Request::from_parts(head, sent.into()), st).await)
}

/// Changes `disabled` of the provider `p` and nothing else: enabled if it is still as `start` names
/// it, else disabled, whatever it is by now. Beside the organization's state key, nothing but its own
/// record is read, and no other field of it is checked for a stop, beyond what makes the record
/// readable ([`whole_record`]). A stop always writes, also on a provider that is disabled already: the
/// new version refuses an enable whose etag was read before it.
async fn set_disabled(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    p: ProviderName,
    start: Option<Etag>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let at = at(&p)?;
    // Each change of a provider moves the organization's state key too: a try that meets one is
    // decided again by the write itself, and only its own record is read again here.
    let within = within.put_again();
    let (disabled, change) = match start {
        None => (true, "changed, disabled"),
        Some(_) => (false, "changed, enabled"),
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = at.find(st).await?;
        check_etag(st.cluster, start.as_ref(), &cur)?;
        let revision = cur.revision;
        let mut new = record(st, &p, cur)?;
        if new.spec.disabled != disabled {
            let old = new.clone();
            new.spec.disabled = disabled;
            new.status = status_after(&at.path, &old, &new.spec, now())?;
            new.metadata.generation += 1;
        } else if !disabled {
            return Ok(Show(new.into()));
        }
        new.metadata.update_time = Some(now());
        new.metadata.etag = None;
        let (key, value) = (at.key.clone(), serde_json::to_vec(&new)?);
        let done = put_within(&within, key, value, revision).await?;
        log_change(by, KIND, &at.path, new.metadata.uid, change, &done);
        match done {
            Ok(revision) => {
                new.metadata.etag = Some(etag(st.cluster, revision));
                return Ok(Show(new.into()));
            }
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::Aborted(format!("{} changed: try again", at.path)))
}

pub async fn delete_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, provider)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let p = ProviderName::parse(&org, &provider)?;
    let q = query(q)?;
    let within = authorized.within()?;
    in_own_task(async move {
        let found = to_delete(&st, &within, &p, q).await?;
        delete_in(&by, within, p, found).await
    })
    .await
}

/// A provider as a delete read it.
struct Found {
    revision: u64,
    /// `None`: its record cannot be read.
    uid: Option<Uuid>,
    turn: (Condition, Operation),
}

/// Reads the provider `p` to delete. Only a disabled one is deleted: nobody signs in with it any
/// more, and nothing new can come to depend on it. One whose record cannot be read is deleted when
/// the request names that very record by its etag, which the refusal of one without gives: nothing
/// else shows it.
async fn to_delete(
    st: &AppState,
    within: &Resolved,
    p: &ProviderName,
    q: DeleteQuery,
) -> Result<Found, ApiError> {
    let at = at(p)?;
    let named = q.etag.is_some();
    let cur = at.find_for_delete(st, q).await?;
    let (revision, what) = (cur.revision, at.path);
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
    let turn = turn(st, within, &p.org).await?;
    Ok(Found {
        revision,
        uid,
        turn,
    })
}

/// Deletes the provider `p` as it was `found`, in its organization as resolved.
async fn delete_in(
    by: &Principal,
    within: Resolved,
    p: ProviderName,
    found: Found,
) -> Result<Show<Empty>, ApiError> {
    let key = provider_key(&p.org, &p.name)?;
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
    let writes = vec![
        Operation::Delete { key },
        Operation::Put {
            key: gone_key(&p)?,
            value: serde_json::to_vec(&gone)?,
        },
        take_turn,
    ];
    let done = transact_within(&within.put_again(), vec![as_read, turn], writes).await?;
    let (uid, change) = match found.uid {
        Some(uid) => (uid, "deleted"),
        None => (Uuid::nil(), "with an unreadable record deleted"),
    };
    log_change(by, KIND, &p.path(), uid, change, &done);
    match done {
        Ok(_) => Ok(Show(Empty {})),
        Err(StoreError::ConditionFailed { .. }) => Err(changed_meanwhile(&p.org)),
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

    /// A create, a change and a delete of a provider on an organization read before a write made
    /// since to its state key: made while it is the same one and active, and otherwise refused with
    /// nothing written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_provider_is_written_only_in_the_organization_the_request_saw() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = crate::testing::principal();
        let idp = |org: &str| ProviderName::parse(org, "idp").unwrap();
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
                let of = idp(&org).scope();
                let within = resolve(&st, &of).await.unwrap();
                let create = async |within: Resolved| {
                    let input = serde_json::from_value(spec(true)).unwrap();
                    create_in(&st, &by, within, idp(&org), input).await
                };
                let mut read = None;
                if call != "create" {
                    let made = create(within.clone()).await.unwrap();
                    read = made.0.metadata.etag;
                    // The minute after it is over.
                    let last = last_change_key(&idp(&org).org).unwrap();
                    store.delete(last, Precondition::None).await.unwrap();
                }
                let q = DeleteQuery { etag: None };
                let found = match call {
                    "delete" => to_delete(&st, &within, &idp(&org), q).await.ok(),
                    _ => None,
                };
                let before = stored().await;
                change_state(&st, &of, within.uid, change).await;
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

    /// A provider written, or another one recorded or deleted, between a delete's reading and its
    /// write: the delete is refused and nothing is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_is_of_what_it_read() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = crate::testing::principal();
        crate::testing::write_project(&store, "acme", "web").await;
        let p = ProviderName::parse("acme", "idp").unwrap();
        let within = resolve(&st, &p.scope()).await.unwrap();
        let input = json!({"spec": {"issuer": "https://idp.example", "audiences": ["torngat"],
                                    "disabled": true}});
        let input = serde_json::from_value(input).unwrap();
        let made = create_in(&st, &by, within, p.clone(), input).await;
        let _made = made.unwrap();
        let last = last_change_key(&p.org).unwrap();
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
        let key = provider_key(&p.org, &p.name).unwrap();
        for meanwhile in [Some(&key), Some(&last), None] {
            let within = resolve(&st, &p.scope()).await.unwrap();
            let q = DeleteQuery { etag: None };
            let found = to_delete(&st, &within, &p, q).await.unwrap();
            if let Some(key) = meanwhile {
                let same = store.get(key).await.unwrap().unwrap().value;
                put(key, &same).await;
            }
            let done = delete_in(&by, within, p.clone(), found).await;
            let left = store.get(&key).await.unwrap();
            let gone = store.get(&gone_key(&p).unwrap()).await.unwrap();
            let refused = meanwhile.is_some();
            assert_eq!(matches!(done, Err(ApiError::Aborted(_))), refused);
            assert_eq!((left.is_some(), gone.is_none()), (refused, refused));
        }
        store.shutdown().await.unwrap();
    }
}
