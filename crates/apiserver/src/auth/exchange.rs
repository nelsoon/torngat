//! The exchange (`POST /v1/orgs/{org}/sessions`, #558): the token of an organization's identity
//! provider, which the gate checked as a person's ([`crate::tokens`]), for a session of Torngat's own
//! ([`torngat_iam::StoredSession`]).
//!
//! It asks no permission, so what it writes is not proved by an [`super::Authorized`] but by its own
//! conditions, in one transaction: the provider's record and the organization's state are as they
//! were when the token was checked and the counts were judged, and so is the count of the
//! organization's sessions. When one of them changed, all is judged again from the token on,
//! [`TRIES`] times at most.
//!
//! The count is exact because whoever adds or removes a session writes it in the same transaction,
//! on the condition that it is as it was read. While it is missing (a new organization, a restore)
//! or damaged, nobody does either, so the sessions can be counted page by page.
//!
//! A program's session lets nobody in after the end of the token that it was made from, until it is
//! renewed (Q781): the same request, with a new token of the same person and the session's own secret,
//! moves that end and takes the groups of the new token. The session's own end, its id and its secret
//! stay, and so does the count, which a renewal neither asks nor writes. A new session needs the
//! secret of its sign-in besides the token: a token that a refresh gave renews a session and makes none, so
//! what the organization says of its length holds.
//!
//! A session that ended is removed by a later exchange: of the same person all of them, of others
//! those found in one of 256 parts of the organization's sessions, taken at random; and before anybody
//! is told that the organization is full, in up to [`PAGES`] pages from there on. Nothing runs in the
//! background. So a few that ended among many that did not can be missed by one exchange, and are
//! found by one of the next.
//!
//! At most [`AT_ONCE_IN_ORGANIZATION`] exchanges are made at once in one organization and
//! [`AT_ONCE`] in the program, apart from the places of the decisions' reads, each for [`MADE_WITHIN`]
//! at most. Both are taken after the token's signature held and the body was read: a stranger, or a
//! slow body, takes none. From before its body is read until it is answered, a request holds one of the places of the
//! whole API: of those, exchanges have [`ARRIVING_IN_ORGANIZATION`] and [`ARRIVING`] at most, as they are
//! the only requests with a body that somebody without any role may send.
//!
//! The people of another organization who switch ([`super::switch`], #559) have a count and places of
//! their own here ([`At`]), kept in the same way. The requests that make them have the places of the
//! exchanges of the organization that the person is of.

use std::collections::HashMap;

use axum::Json;
use axum::extract::Extension;
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::OffsetDateTime;
use torngat_accounts::browser::Offer;
use torngat_api::Name;
use torngat_api::session::{CreateSessionRequest, CreateSessionResponse, SessionInfo, WEB_CLIENT};
use torngat_api::tenancy::{Organization, StateKey, Unreadable};
use torngat_api::whoami::WhoAmI;
use torngat_iam::{
    NewSessionError, NotRenewed, Owner, Person, PersonOwner, SessionCount, SignIn, StoredSession,
    session_count_path, session_path, switch_count_path, switch_path,
};
use torngat_oidc::Refusal;
use torngat_pki::{Holder, SessionId, SessionToken};
use torngat_store::{
    Condition, Key, Operation, Prefix, ReadSet, Rows, StoreError, Transaction, Versioned,
};
use zeroize::{Zeroize, Zeroizing};

use super::browser::REGISTRATION;
use super::passkey::Stranger;
use super::proof::Again;
use super::session::is_web;
use super::*;
use crate::answer::{Answer, Answered, Show};
use crate::crud::retry_wait;
use crate::handlers::{body, now, store_key};
use crate::identity_providers::secret_key;
use crate::load::LOAD_WITHIN;
use crate::merge::Tagged;
use crate::shape::Form;
use crate::tenancy::{Body, read_state, record_key, state_key};
use crate::tokens::code::SentCode;
use crate::web::session_cookie;

pub(crate) mod code;

/// Exchanges at once in one organization. They end one after another on its count in any case: a few
/// keep the tries few. Chosen, not measured, as [`AT_ONCE`] is.
pub const AT_ONCE_IN_ORGANIZATION: usize = 4;
/// Exchanges at once in one program.
pub const AT_ONCE: usize = 32;
/// Sessions of one person in an organization: one more ends the oldest, and a sign-in in a browser the
/// oldest of a browser alone, as a website can make one begin.
pub const MAX_SESSIONS_PER_PERSON: usize = 8;
/// Sessions of one service account as one account of another organization ([`super::switch`]), of each of its
/// keys: those of one that was removed do not keep the next one out. None is ended for one more: the
/// program that has it may be another copy of the same one, at work.
pub const MAX_SESSIONS_OF_SERVICE: usize = 32;
/// Sessions of an organization, those that ended and are not yet removed too.
pub const MAX_SESSIONS: u32 = 4096;
/// Of those, the last ones, which only people with a role on the organization itself get: a provider
/// that vouches for strangers does not keep out who can stop it.
pub const KEPT_FOR_ROLES: u32 = 256;
/// Rows of other people read to find sessions that ended, and how many of those are removed: with what
/// else is [`WRITTEN`] and a person's own, one transaction holds them.
const LOOKED_AT: usize = 32;
const REMOVED: usize = 5;
/// What the write of a new session puts, at most: it, the count, and a local user's account.
const WRITTEN: usize = 3;
// There is no place left. Whoever writes one thing more takes it from `REMOVED`, or a person with many old
// sessions does not sign in any more.
const _: () = assert!(WRITTEN + MAX_SESSIONS_PER_PERSON + REMOVED <= torngat_store::MAX_OPERATIONS);
/// Exchanges let in at once and not answered yet, in one organization and in one program: a part of
/// the places of the whole API ([`crate::places`]), which slow bodies would fill. Chosen, not measured.
pub const ARRIVING_IN_ORGANIZATION: usize = 16;
pub const ARRIVING: usize = 64;
/// How many switches one transaction removes when what the two organizations agreed has changed.
const CLEARED: usize = 14;
/// How long one exchange may hold its place.
pub(super) const MADE_WITHIN: Duration = Duration::from_secs(10);
/// Rows of a page of an organization's sessions.
const PAGE: usize = 100;
/// Pages read to find sessions that ended before anybody is told that the organization is full. About a
/// fifth of a full organization, so that who is refused over and over costs no more than that each time.
const PAGES: usize = 8;
/// How often one exchange, or the end of one session, is tried while what it rests on changes.
pub(super) const TRIES: usize = 5;

/// The places of the exchanges at once, shared by its clones.
#[derive(Debug, Clone)]
pub(crate) struct Exchanges {
    /// Of those let in, from before their body is read until they are answered.
    pub(super) arriving: Places,
    /// Of those being made.
    pub(super) made: Places,
    /// Of those with a code, from before the provider is asked.
    pub(crate) codes: Places,
}

impl Default for Exchanges {
    fn default() -> Self {
        Self {
            arriving: Places::new(ARRIVING_IN_ORGANIZATION, ARRIVING),
            made: Places::new(AT_ONCE_IN_ORGANIZATION, AT_ONCE),
            codes: Places::new(code::AT_ONCE_EACH, code::AT_ONCE),
        }
    }
}

/// So many at once in one organization, and in all.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    taken: Arc<Mutex<HashMap<Name, usize>>>,
    each: usize,
    all: usize,
}

/// A place, given back when dropped.
#[derive(Debug)]
pub(crate) struct Taken {
    of: Places,
    org: Name,
}

impl Places {
    pub(crate) fn new(each: usize, all: usize) -> Self {
        let taken = Arc::default();
        Self { taken, each, all }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Name, usize>> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Only for an organization that is there: that of a person whose token held, or that has the provider
    /// whose code came.
    pub(crate) fn take(&self, org: &Name) -> Result<Taken, ApiError> {
        let mut made = self.lock();
        let here = made.get(org).copied().unwrap_or(0);
        if here >= self.each || made.values().sum::<usize>() >= self.all {
            return Err(ApiError::SignInBusy);
        }
        made.insert(org.clone(), here + 1);
        Ok(Taken {
            of: self.clone(),
            org: org.clone(),
        })
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let mut made = self.of.lock();
        if let Some(here) = made.get_mut(&self.org) {
            *here -= 1;
            if *here == 0 {
                made.remove(&self.org);
            }
        }
    }
}

/// A person let in by the token of their provider, to be given a session.
#[derive(Debug, Clone)]
pub(crate) struct Exchange {
    gate: Gate,
    caller: Caller,
    again: Again,
    /// Where the request came from, for the log.
    source: Option<Source>,
    /// Whether the web interface's pages of the sign-in sent it.
    of_browser: bool,
    /// Whether they came with a provider's code, for which we asked for the token ourselves.
    with_a_code: bool,
    /// Held until the request is over.
    _arriving: Arc<Taken>,
}

/// What the checks of one moment gave.
struct SignedInNow<'a> {
    person: &'a Person,
    org: &'a Name,
    uid: uuid::Uuid,
    record: &'a Stamp,
    vouched: Vouched,
}

impl<'a> SignedInNow<'a> {
    fn of(caller: &'a Caller) -> Result<Self, ApiError> {
        match (&caller.principal, &caller.checked, caller.vouched) {
            (Principal::User(person), Some(record), Some(vouched)) => match &person.owner {
                PersonOwner::Organization { name, uid } => Ok(Self {
                    person,
                    org: name,
                    uid: *uid,
                    record,
                    vouched,
                }),
                PersonOwner::Platform => Err(ApiError::Unauthenticated),
            },
            _ => Err(ApiError::Unauthenticated),
        }
    }
}

/// Where sessions are: those of an organization's own people, or the switches there of another's.
#[derive(Debug, Clone, Copy)]
pub(super) struct At<'a> {
    /// The organization that they are sessions at.
    pub(super) org: &'a Name,
    pub(super) uid: Uuid,
    /// Of switches, the organization whose people they are of, and since when the two agree
    /// ([`crate::external::agreed_since`]): a switch made before that is over.
    pub(super) switches: Option<(&'a Name, u64)>,
}

impl At<'_> {
    fn key(&self, id: &SessionId) -> Result<Key, ApiError> {
        match self.switches {
            None => {
                let (keyspace, path) = session_path(self.org, id);
                store_key(keyspace, &path)
            }
            Some((home, _)) => {
                let (keyspace, path) = switch_path(self.org, home, id);
                store_key(keyspace, &path)
            }
        }
    }

    fn count_key(&self) -> Result<Key, ApiError> {
        match self.switches {
            None => {
                let (keyspace, path) = session_count_path(self.org);
                store_key(keyspace, &path)
            }
            Some((home, _)) => {
                let (keyspace, path) = switch_count_path(self.org, home);
                store_key(keyspace, &path)
            }
        }
    }

    /// Those whose holder begins with `below`: all, one part in 256, one person's.
    fn under(&self, below: &[&str]) -> Result<Prefix, ApiError> {
        let org = self.org.as_str();
        let below = below.iter().copied();
        let under = match self.switches {
            None => Prefix::new("iam", ["orgs", org, "sessions"].into_iter().chain(below)),
            Some((home, _)) => Prefix::new(
                "iam",
                ["orgs", org, "visits", home.as_str(), "sessions"]
                    .into_iter()
                    .chain(below),
            ),
        };
        under.map_err(|e| ApiError::Internal(e.to_string()))
    }

    pub(super) fn of_person(&self, holder: &Holder) -> Result<Prefix, ApiError> {
        let (part, rest) = holder.parts();
        self.under(&[part, rest])
    }

    /// The session stored at `key`; `None`: one that the gate lets nobody in with.
    fn session_at(&self, key: &Key, v: &Versioned) -> Option<StoredSession> {
        let mut end = key.as_str().rsplit('/');
        let (id, rest, part) = (end.next()?, end.next()?, end.next()?);
        let id = SessionId::parse(&format!("{part}{rest}"), id).ok()?;
        match self.switches {
            None => StoredSession::decode(Owner::Organization(self.uid), &id, &v.value).ok(),
            Some((_, since)) if v.revision <= since => None,
            Some((home, _)) => StoredSession::decode_switch(self.uid, home, &id, &v.value).ok(),
        }
    }

    fn is_over(&self, key: &Key, v: &Versioned, now: OffsetDateTime) -> bool {
        self.session_at(key, v).is_none_or(|s| s.is_over(now))
    }

    /// Those of `rows` that are over, [`REMOVED`] at most, and none under `but`: the person's own are
    /// counted by themselves.
    fn ended_of(&self, rows: Rows, but: Option<&Prefix>, now: OffsetDateTime) -> Vec<Key> {
        let over = rows.into_iter().filter(|(key, v)| {
            !but.is_some_and(|own| key.has_prefix(own)) && self.is_over(key, v, now)
        });
        over.map(|(key, _)| key).take(REMOVED).collect()
    }

    /// Of the holder's own sessions, those to remove for `new`: those that are over, also by another
    /// generation of their provider's settings than its own, and of the others those past
    /// [`MAX_SESSIONS_PER_PERSON`], of a browser alone when it is: first those that let nobody in until
    /// they are renewed, then the oldest. A service's takes the place of none: past
    /// [`MAX_SESSIONS_OF_SERVICE`] with its key it is not made. Those with another key neither go nor
    /// count, and those of another reference are over. No more than [`MAX_SESSIONS_PER_PERSON`] in all: a
    /// person never has more, and of a service's that are over the rest goes the next time.
    fn no_longer_kept(
        &self,
        own: Rows,
        new: &StoredSession,
        now: OffsetDateTime,
    ) -> Result<(Vec<Key>, Vec<Key>), ApiError> {
        let (web, generation) = (is_web(new), new.provider_generation());
        let reference = |s: &StoredSession| s.service().map(|v| v.reference);
        let with_key = |s: &StoredSession| s.service().map(|v| v.key);
        let (is_service, referred, key) = (new.service().is_some(), reference(new), with_key(new));
        let goes_on = |s: &StoredSession| {
            !s.is_over(now) && s.provider_generation() == generation && reference(s) == referred
        };
        // `None`, for one that is over, comes first.
        let mut own: Vec<_> = own
            .into_iter()
            .map(|(at, v)| (self.session_at(&at, &v).filter(goes_on), at))
            .filter(|(going, _)| going.as_ref().is_none_or(|s| with_key(s) == key))
            .map(|(going, at)| {
                let going = going.map(|s| (!s.ended(now), s.create_time(), is_web(&s)));
                (going, at)
            })
            .collect();
        own.sort();
        let lasting = own.split_off(own.partition_point(|(made, _)| made.is_none()));
        let (most, full) = match is_service {
            true => (MAX_SESSIONS_OF_SERVICE, ApiError::ServiceSessionsFull),
            false => (MAX_SESSIONS_PER_PERSON, ApiError::PersonSessionsFull),
        };
        let past = (lasting.len() + 1).saturating_sub(most);
        let may_go = lasting
            .into_iter()
            .filter(|(made, _)| !is_service && (!web || made.is_some_and(|(.., of_web)| of_web)));
        let oldest: Vec<_> = may_go.map(|(_, key)| key).take(past).collect();
        if oldest.len() < past {
            return Err(full);
        }
        let ended = own.into_iter().map(|(_, key)| key);
        let ended = ended.take(MAX_SESSIONS_PER_PERSON.saturating_sub(oldest.len()));
        Ok((ended.collect(), oldest))
    }
}

/// What one try read, in one view of the store: keys, each with what is there.
pub(super) struct Found {
    state: (Key, Option<Versioned>),
    count: Option<Versioned>,
    /// The records that the try rests on: the provider's, the session's own.
    rests: Vec<(Key, Option<Versioned>)>,
}

impl Found {
    /// The state of the organization `org`, if it has one. An error: it cannot be read.
    pub(super) fn state_of(&self, org: &Name) -> Result<Option<StateKey>, Unreadable> {
        let state = self.state.1.as_ref();
        state.map(|v| read_state(&organization(org), v)).transpose()
    }

    /// Whether the organization `org` with the `uid` is there, and no other under its name.
    pub(super) fn is_of(&self, org: &Name, uid: Uuid) -> bool {
        let state = self.state_of(org).ok().flatten();
        state.is_some_and(|s| s.uid == uid && !matches!(s.state, Life::Gone(_)))
    }

    /// Whether `record`, one of those that the try rests on, is as it was read before.
    pub(super) fn has(&self, record: &Stamp) -> bool {
        let now = self.at(&record.key).map(|v| v.revision);
        now == record.revision
    }

    /// What is at `key`, one of those that the try rests on.
    pub(super) fn at(&self, key: &Key) -> Option<&Versioned> {
        let (_, v) = self.rests.iter().find(|(k, _)| k == key)?;
        v.as_ref()
    }

    /// How long the organization `org` with the `uid`, whose record is at `key`, lets a session last, of the
    /// web interface (`web`) or of a program.
    pub(super) fn session_length(
        &self,
        key: &Key,
        (org, uid): (&Name, Uuid),
        web: bool,
    ) -> Result<time::Duration, ApiError> {
        let read = self.at(key);
        let read = read.and_then(|v| serde_json::from_slice::<Organization>(&v.value).ok());
        let read = read.filter(|o| o.metadata.uid == uid).ok_or_else(|| {
            tracing::error!(%org, "the record of an organization cannot be read: no session is made there");
            ApiError::SignInUnreadable
        })?;
        let seconds = match web {
            true => read.spec.web_session(),
            false => read.spec.cli_session(),
        };
        Ok(time::Duration::seconds(seconds.into()))
    }

    /// That all that the try rests on is as it was read, and the organization's state unless `but_state`.
    fn rests_are_as_they_were(&self, but_state: bool) -> Vec<Condition> {
        let state = (!but_state).then_some(&self.state);
        let rests = self.rests.iter().chain(state);
        let was = |(key, v): &(Key, Option<Versioned>)| {
            as_it_was(key.clone(), v.as_ref().map(|v| v.revision))
        };
        rests.map(was).collect()
    }

    /// How many sessions the organization has; `None`: nobody can tell from the count.
    pub(super) fn sessions(&self) -> Option<u32> {
        let count = SessionCount::decode(&self.count.as_ref()?.value).ok()?;
        Some(count.0)
    }
}

/// What makes room for one more session.
pub(super) struct Room {
    /// Of those that are over, some.
    ended: Vec<Key>,
    /// The person's own that the new one takes the place of.
    oldest: Vec<Key>,
    /// How many are left without either.
    kept: u32,
}

impl Room {
    /// Whether `limit` sessions or more are left. One in the place of an older one of theirs takes no
    /// other.
    pub(super) fn is_past(&self, limit: u32) -> bool {
        self.oldest.is_empty() && self.kept >= limit
    }
}

/// The sessions of an organization in the store, or the switches there: the one place that reads them
/// together with their count, and that writes either.
pub(super) struct Stored<'a> {
    state: &'a AppState,
    at: At<'a>,
    /// For the sign-in of a local user ([`super::emergency`]), the write of their account, which goes with
    /// that of the session. What is written then does not rest on the organization's state, but on the
    /// user's record, which is among the rests: every act on them writes it, and an organization that has one is not deleted.
    of_user: Option<Operation>,
}

/// A session that was made, and what its browser is offered.
pub(super) type Made = (SessionToken, StoredSession, Option<Offer>);

impl<'a> Stored<'a> {
    pub(super) fn new(state: &'a AppState, at: At<'a>) -> Self {
        let of_user = None;
        Self { state, at, of_user }
    }

    pub(super) fn of_user(state: &'a AppState, at: At<'a>, account: Operation) -> Self {
        let of_user = Some(account);
        Self { state, at, of_user }
    }

    /// One try of a new session for the `client` of the `caller`, whose own are `own`, by the sign-in `from`;
    /// their provider's record was `checked`. `None`: something it rests on changed, or the sessions had to
    /// be counted.
    pub(super) async fn add_one(
        &self,
        gate: &Gate,
        (found, own): (&Found, Rows),
        (caller, checked): (&Principal, Option<&Stamp>),
        from: &SignIn<'_>,
        client: &Name,
    ) -> Result<Option<Made>, ApiError> {
        let Some(count) = found.sessions() else {
            self.count_again(found).await?;
            return Ok(None);
        };
        let now = now();
        let made = StoredSession::make(from, client.clone(), now);
        let (token, session) = made.map_err(|e| match e {
            // Within the minute that a token is accepted for after its end, or it was issued longer ago than
            // a session lasts.
            NewSessionError::Ended => ApiError::TokenRefused(Refusal::TokenExpired),
            e => ApiError::Internal(e.to_string()),
        })?;
        let (session, offer) = browser::offered(session, token.id())?;
        let new = (&token, &session);
        let room = self.room(found, count, own, new, now).await?;
        let Some(room) = room else { return Ok(None) };
        let full = room.is_past(MAX_SESSIONS)
            || room.is_past(MAX_SESSIONS - KEPT_FOR_ROLES)
                && match self.has_a_role(gate, caller, checked, found).await? {
                    Some(has) => !has,
                    None => return Ok(None),
                };
        let made = self.add(found, room, full, new, now).await?;
        Ok(made.then_some((token, session, offer)))
    }

    /// Whether the `caller` has a role on the organization itself, a custom one too: one that reads it,
    /// as every predefined one does. The deny rules are left out: one takes a permission away and not the
    /// role, and one that cannot be read must not keep out who deletes it. `None`: what they were `checked`
    /// against, or the organization, changed since `found`. It refuses nobody a request, so it is neither
    /// counted nor logged as that.
    async fn has_a_role(
        &self,
        gate: &Gate,
        caller: &Principal,
        checked: Option<&Stamp>,
        found: &Found,
    ) -> Result<Option<bool>, ApiError> {
        let (state, evaluator, org) = (self.state, &gate.evaluator, self.at.org);
        let who = evaluator.who(caller);
        let on = Node::from(&organization(org));
        let loads = &state.loads;
        let read = loads.read(&state.seam, &who, &on, checked, true, None);
        let mut read = read.await?;
        read.facts.rules = Some(Vec::new());
        let now = read.nodes.first().and_then(|n| n.stamp.revision);
        if read.checked.as_ref() != checked || now != found.state.1.as_ref().map(|v| v.revision) {
            return Ok(None);
        }
        let (reads, on) = (Permission::TenancyOrganizationsGet, On::Node(on));
        let unchecked = |e: &dyn std::fmt::Display| {
            tracing::error!(%org, error = %e, "a role could not be checked");
            ApiError::PermissionUnchecked
        };
        let custom = read.roles(|name| read.binds(name));
        let evaluator = with_custom(state, evaluator, custom).map_err(|e| unchecked(&e))?;
        let question = Question {
            who: &who,
            permission: reads,
            scope: on.scope(),
            gives: None,
        };
        let judged = judge(
            state,
            &*evaluator,
            &mut read.facts,
            &mut read.places,
            &question,
        )
        .await;
        match judged.outcome {
            Ok(outcome) => Ok(Some(matches!(outcome, Outcome::Allow { .. }))),
            // They may have one, under a condition.
            Err(Undecided::NoAnswer) => Err(ApiError::ConditionUnanswered),
            Err(e) => Err(unchecked(&e)),
        }
    }

    /// The organization's state and count, what is at `rests`, and what is under `own`.
    pub(super) async fn read(
        &self,
        rests: Vec<Key>,
        own: Vec<Prefix>,
    ) -> Result<(Found, Rows), ApiError> {
        let state = state_key(&organization(self.at.org))?;
        let mut keys = vec![state, self.at.count_key()?];
        keys.extend(rests);
        let until = tokio::time::Instant::now() + LOAD_WITHIN;
        let set = ReadSet::new(keys.clone(), own)?;
        let read = self.state.seam.read_set(set, until).await;
        let read = read.map_err(|e| unread(self.at.org, e))?;
        let mut values = keys.into_iter().zip(read.keys);
        let (Some(state), Some((_, count))) = (values.next(), values.next()) else {
            return Err(unread(self.at.org, "fewer values than keys"));
        };
        let rests = values.collect();
        let found = Found {
            state,
            count,
            rests,
        };
        let own = read.prefixes.into_iter().next().unwrap_or_default();
        Ok((found, own))
    }

    /// What goes for the new session, of somebody whose own are `own`. `None`: the count says fewer than
    /// there are, so they were counted again.
    pub(super) async fn room(
        &self,
        found: &Found,
        count: u32,
        own: Rows,
        (token, session): (&SessionToken, &StoredSession),
        now: OffsetDateTime,
    ) -> Result<Option<Room>, ApiError> {
        let id = token.id();
        let (mut ended, oldest) = self.at.no_longer_kept(own, session, now)?;
        // Read after the count: a session removed since is not in it or moved the count, and the
        // write then fails. The part is one in 256, by what is random in the new session's name.
        let part = self.at.under(&[&id.id()[..2]])?;
        let others = self.state.seam.list(&part, None, LOOKED_AT).await;
        let others = others.map_err(|e| unread(self.at.org, e))?;
        let own = self.at.of_person(id.holder())?;
        ended.extend(self.at.ended_of(others, Some(&own), now));

        let going = (ended.len() + oldest.len()) as u32;
        let Some(kept) = count.checked_sub(going) else {
            self.count_again(found).await?;
            return Ok(None);
        };
        Ok(Some(Room {
            ended,
            oldest,
            kept,
        }))
    }

    /// Writes the new session, or, where there is no room for it (`full`), removes some that are over.
    /// `false`: it is not there, and may be tried again.
    pub(super) async fn add(
        &self,
        found: &Found,
        room: Room,
        full: bool,
        (token, session): (&SessionToken, &StoredSession),
        now: OffsetDateTime,
    ) -> Result<bool, ApiError> {
        let Room {
            mut ended,
            oldest,
            kept,
        } = room;
        let id = token.id();
        if full {
            // Where there is no room, none of theirs is replaced ([`Room::is_past`]).
            let count = kept + ended.len() as u32;
            if ended.is_empty() {
                ended = self.more_ended(&id.id()[..2], now).await?;
            }
            if ended.is_empty() {
                return Err(ApiError::SessionsFull);
            }
            // Those that ended go although nobody gets in yet: they would fill it for good. None that
            // still lets somebody in does.
            let left = count - ended.len() as u32;
            self.commit(found, left, None, ended).await?;
            return Ok(false);
        }
        ended.extend(oldest);
        let new = Some((self.at.key(id)?, encoded(session)?));
        self.commit(found, kept + 1, new, ended).await
    }

    /// Sessions that ended, [`REMOVED`] at most, looked for in [`PAGES`] pages from the part `from` on,
    /// and from the first again after the last.
    async fn more_ended(&self, from: &str, now: OffsetDateTime) -> Result<Vec<Key>, ApiError> {
        let all = self.at.under(&[])?;
        let from = Key::try_from(self.at.under(&[from])?.as_str().to_owned());
        let mut after = Some(from.map_err(|e| ApiError::Internal(e.to_string()))?);
        for _ in 0..PAGES {
            let page = self.state.seam.list(&all, after.as_ref(), PAGE).await;
            let page = page.map_err(|e| unread(self.at.org, e))?;
            let more = page.last().filter(|_| page.len() == PAGE);
            after = more.map(|(key, _)| key.clone());
            let ended = self.at.ended_of(page, None, now);
            if !ended.is_empty() {
                return Ok(ended);
            }
        }
        Ok(Vec::new())
    }

    /// The one write of sessions: `new` is there, those of `removed` are not, and the organization
    /// has `count`, all at once, while all is as `found`. `false`: it is not, and nothing is written.
    pub(super) async fn commit(
        &self,
        found: &Found,
        count: u32,
        new: Option<(Key, Vec<u8>)>,
        removed: Vec<Key>,
    ) -> Result<bool, ApiError> {
        let count_key = self.at.count_key()?;
        let mut conditions = found.rests_are_as_they_were(self.of_user.is_some());
        let counted = found.count.as_ref().map(|v| v.revision);
        conditions.push(as_it_was(count_key.clone(), counted));
        let mut operations = vec![Operation::Put {
            key: count_key,
            value: SessionCount(count).encode()?,
        }];
        if let Some((key, value)) = new {
            conditions.push(Condition::Absent { key: key.clone() });
            operations.push(Operation::Put { key, value });
            operations.extend(self.of_user.clone());
        }
        operations.extend(removed.into_iter().map(|key| Operation::Delete { key }));
        let txn = Transaction::new(conditions, operations);
        is_written(self.state.seam.transact(txn).await)
    }

    /// Writes `session` over the one at `key`, which is among what `found` rests on: there are as many as
    /// before, so the count is neither asked nor written. `false`: as [`Self::commit`].
    async fn replace(
        &self,
        found: &Found,
        key: Key,
        session: &StoredSession,
    ) -> Result<bool, ApiError> {
        let value = encoded(session)?;
        let conditions = found.rests_are_as_they_were(false);
        let txn = Transaction::new(conditions, vec![Operation::Put { key, value }]);
        is_written(self.state.seam.transact(txn).await)
    }

    /// Removes those written before the revision `since`, a page at a time. Of an organization that is not
    /// there nothing is written: its rows go with it.
    pub(super) async fn clear(&self, since: u64) -> Result<(), ApiError> {
        let (all, mut after, mut failed) = (self.at.under(&[])?, None, 0);
        while failed < TRIES {
            let (found, _) = self.read(Vec::new(), Vec::new()).await?;
            let state = found.state_of(self.at.org);
            let state = state.map_err(|_| ApiError::SignInUnreadable)?;
            if state.is_none_or(|s| matches!(s.state, Life::Gone(_))) {
                return Ok(());
            }
            let page = self.state.seam.list(&all, after.as_ref(), PAGE).await;
            let page = page.map_err(|e| unread(self.at.org, e))?;
            let next = page.last().filter(|_| page.len() == PAGE);
            let next = next.map(|(key, _)| key.clone());
            let over = page.into_iter().filter(|(_, v)| v.revision < since);
            let over: Vec<_> = over.map(|(key, _)| key).take(CLEARED).collect();
            if over.is_empty() {
                if next.is_none() {
                    return Ok(());
                }
                after = next;
                continue;
            }
            let left = found
                .sessions()
                .and_then(|n| n.checked_sub(over.len() as u32));
            let done = match left {
                Some(left) => self.commit(&found, left, None, over).await?,
                None => {
                    self.count_again(&found).await?;
                    false
                }
            };
            if !done {
                failed += 1;
                retry_wait(failed).await;
            }
        }
        Err(ApiError::SessionNotEnded)
    }

    /// Makes the count from the sessions there are, while the one that `found` holds cannot be used.
    /// When something changed meanwhile, nothing is written.
    pub(super) async fn count_again(&self, found: &Found) -> Result<(), ApiError> {
        if found.count.is_some() {
            tracing::warn!(org = %self.at.org, "the count of an organization's sessions is damaged: \
                they are counted again");
        }
        let all = self.at.under(&[])?;
        let (mut sessions, mut after) = (0, None);
        loop {
            let page = self.state.seam.list(&all, after.as_ref(), PAGE).await;
            let page = page.map_err(|e| unread(self.at.org, e))?;
            sessions += page.len() as u32;
            match page.into_iter().next_back() {
                Some((last, _)) => after = Some(last),
                None => break,
            }
        }
        let made = self.commit(found, sessions, None, Vec::new());
        made.await.map(|_| ())
    }
}

impl Exchange {
    /// Of a `caller` whose token held. An administrator's key is refused with what to do instead.
    pub(super) fn new(
        gate: &Gate,
        caller: Caller,
        again: Again,
        source: Option<Source>,
        of_browser: bool,
    ) -> Result<Self, ApiError> {
        if matches!(caller.principal, Principal::AdminKey { .. }) {
            return Err(ApiError::FailedPrecondition(
                "an administrator key needs no session: make each request with the key itself"
                    .into(),
            ));
        }
        let tokens = gate.tokens.as_ref().ok_or(ApiError::Unauthenticated)?;
        let org = SignedInNow::of(&caller)?.org;
        let arriving = Arc::new(tokens.exchanges().arriving.take(org)?);
        Ok(Self {
            gate: gate.clone(),
            caller,
            again,
            source,
            of_browser,
            with_a_code: false,
            _arriving: arriving,
        })
    }

    /// A session for the person, and what its holder is told. `secret` is that of the sign-in.
    async fn make(
        &self,
        client: Name,
        secret: Option<Zeroizing<String>>,
    ) -> Result<NewSession, ApiError> {
        let web = client.as_str() == WEB_CLIENT;
        if web && !self.of_browser {
            return Err(ApiError::OtherOrigin);
        }
        let by = self.signed_in_by(web)?;
        // The whole `nonce` was compared: by the web interface's pages before they sent the token, or here
        // with that of a code.
        match secret {
            None if web => {}
            Some(secret) if !web && is_a_secret(&secret) => {
                // A token that a refresh gave is no sign-in: it has the `nonce` of the one before, whose
                // secret is kept nowhere, or none.
                let of = by.vouched.of_secret.map(|hash| torngat_pki::hex(&hash));
                let sent = torngat_pki::hex_sha256(secret.as_bytes());
                if !of.is_some_and(|of| torngat_pki::digest_eq(&of, &sent)) {
                    return Err(ApiError::FailedPrecondition(
                        "this token is not of a sign-in with this secret: sign in again".into(),
                    ));
                }
            }
            _ => {
                return Err(ApiError::InvalidArgument(
                    "secret must be the 43 characters of base64url that this sign-in was begun \
                     with, and is not for the client web"
                        .into(),
                ));
            }
        }
        self.within(&by, Wanted::New(client)).await
    }

    /// The session whose text is `session` for longer, by the token that the caller came with. No reason is
    /// given for one that is not there, or of somebody else.
    async fn renew(&self, session: &str) -> Result<NewSession, ApiError> {
        let by = self.signed_in_by(false)?;
        let session = SessionToken::parse(session).map_err(|_| ApiError::Unauthenticated)?;
        self.within(&by, Wanted::Renewal(session)).await
    }

    /// Who came, by a sign-in of the web interface's pages or (not `web`) of a program.
    fn signed_in_by(&self, web: bool) -> Result<SignedInNow<'_>, ApiError> {
        let by = SignedInNow::of(&self.caller)?;
        // A provider's token of one kind of sign-in is worth nothing to a thief at the other, and a
        // browser gets no session that a script could read. One of the web interface's is for the client
        // that the provider's record has for it, and not for the command line's in a page.
        if by.vouched.by != SignedInBy::asked(web) || web != self.of_browser {
            return Err(ApiError::FailedPrecondition(
                "this sign-in is of another kind of client: sign in again".into(),
            ));
        }
        Ok(by)
    }

    /// Does what is `wanted`, in a place of the organization's and for so long at most.
    async fn within(&self, by: &SignedInNow<'_>, wanted: Wanted) -> Result<NewSession, ApiError> {
        let tokens = self.gate.tokens.as_ref();
        let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
        let places = &tokens.exchanges().made;
        let _place = places.take(by.org)?;
        // Boxed: with the time limit around it, the future is nested too deep for the compiler.
        let made = tokio::time::timeout(MADE_WITHIN, Box::pin(self.tries(wanted)));
        made.await.unwrap_or(Err(ApiError::SignInBusy))
    }

    async fn tries(&self, wanted: Wanted) -> Result<NewSession, ApiError> {
        let mut caller = self.caller.clone();
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            match &wanted {
                Wanted::New(client) => {
                    if let Some((token, session, offer)) = self.once(&mut caller, client).await? {
                        return self.answer(caller.principal, token, &session, offer);
                    }
                }
                Wanted::Renewal(token) => {
                    if let Some(session) = self.renew_once(&mut caller, token).await? {
                        return self.renewed(caller.principal, token, &session);
                    }
                }
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// One try of a renewal. `None`: as [`Self::once`].
    async fn renew_once(
        &self,
        caller: &mut Caller,
        token: &SessionToken,
    ) -> Result<Option<StoredSession>, ApiError> {
        let by = SignedInNow::of(caller)?;
        let at = At {
            org: by.org,
            uid: by.uid,
            switches: None,
        };
        let stored = Stored::new(&self.gate.state, at);
        let key = at.key(token.id())?;
        let rests = vec![by.record.key.clone(), key.clone()];
        let (found, _) = stored.read(rests, Vec::new()).await?;
        if !found.is_of(by.org, by.uid) || !found.has(by.record) {
            *caller = self.caller.same(self.again.check().await?)?;
            return Ok(None);
        }
        let session = found.at(&key).and_then(|v| at.session_at(&key, v));
        // The same work whether or not there is one.
        let proved = token.proves(session.as_ref().map(StoredSession::secret_sha256));
        let session = session.filter(|_| proved);
        let session = session.ok_or(ApiError::Unauthenticated)?;
        let from = SignIn {
            person: by.person,
            token_iat: by.vouched.issued,
            provider_generation: by.vouched.generation,
            lasts: None,
            renewable: true,
        };
        let renewed = session.renewed(token.id(), &from, now());
        let renewed = renewed.map_err(|e| match e {
            NotRenewed::NotOne | NotRenewed::AnotherPerson => ApiError::Unauthenticated,
            NotRenewed::Ended => ApiError::SessionEnded,
            NotRenewed::TokenEnded => ApiError::TokenRefused(Refusal::TokenExpired),
            NotRenewed::OlderToken => ApiError::FailedPrecondition(
                "this token is older than the one that the session was renewed with last: get \
                 another of the provider"
                    .into(),
            ),
            NotRenewed::Damage(e) => ApiError::Internal(e.to_string()),
        })?;
        let written = stored.replace(&found, key, &renewed).await?;
        Ok(written.then_some(renewed))
    }

    /// One try. `None`: something it rests on changed, or the sessions had to be counted; `caller` is
    /// then who the token names now.
    async fn once(&self, caller: &mut Caller, client: &Name) -> Result<Option<Made>, ApiError> {
        let by = SignedInNow::of(caller)?;
        let holder = Holder::person(by.person.provider_uid, by.person.subject.as_str());
        let at = At {
            org: by.org,
            uid: by.uid,
            switches: None,
        };
        let stored = Stored::new(&self.gate.state, at);
        // The organization's record says how long a session lasts.
        let says_how_long = record_key(&organization(by.org))?;
        let mut rests = vec![by.record.key.clone(), says_how_long.clone()];
        let web = client.as_str() == WEB_CLIENT;
        let secret = match web && !self.with_a_code {
            true => Some(secret_key(by.org, by.person.provider_uid)?),
            false => None,
        };
        rests.extend(secret.clone());
        let (found, own) = stored.read(rests, vec![at.of_person(&holder)?]).await?;
        if !found.is_of(by.org, by.uid) || !found.has(by.record) {
            // Who the token names, by the records as they are: refused when it is nobody now, or a
            // person of another provider.
            *caller = self.caller.same(self.again.check().await?)?;
            return Ok(None);
        }
        // Whose client has a secret signs people in by a code alone (Q830 a): a token of it that a page has
        // is of no sign-in of ours.
        if secret.is_some_and(|key| found.at(&key).is_some()) {
            return Err(ApiError::FailedPrecondition(
                "this provider's client has a secret: its code is exchanged by the API, begin the \
                 sign-in again"
                    .into(),
            ));
        }
        let lasts = found.session_length(&says_how_long, (by.org, by.uid), web)?;
        let from = SignIn {
            person: by.person,
            token_iat: by.vouched.issued,
            provider_generation: by.vouched.generation,
            lasts: Some(lasts),
            renewable: !web,
        };
        let who = (&caller.principal, caller.checked.as_ref());
        stored
            .add_one(&self.gate, (&found, own), who, &from, client)
            .await
    }

    fn answer(
        &self,
        by: Principal,
        token: SessionToken,
        session: &StoredSession,
        offer: Option<Offer>,
    ) -> Result<NewSession, ApiError> {
        let (id, client) = (token.id().id(), session.client());
        let (person, source) = (by.name(), self.source);
        tracing::info!(%person, session = id, %client, ?source, "signed in: a session was made");
        let org = SignedInNow::of(&self.caller)?.org;
        told_once(by, org, (id, token.encode()), session, offer)
    }

    /// The answer to a renewal, whose caller has the session's text.
    fn renewed(
        &self,
        by: Principal,
        token: &SessionToken,
        session: &StoredSession,
    ) -> Result<NewSession, ApiError> {
        let id = token.id().id();
        let (person, source) = (by.name(), self.source);
        tracing::info!(%person, session = id, ?source, "a session was renewed");
        let told = told(by, SignedInNow::of(&self.caller)?.org, id, session);
        Ok(NewSession {
            told,
            cookie: None,
            offer: None,
        })
    }
}

/// What somebody came for with their provider's token.
enum Wanted {
    /// A session of this client.
    New(Name),
    /// This session for longer.
    Renewal(SessionToken),
}

/// Whether `text` can be the secret of a sign-in: 32 bytes in base64url, as [`PROGRAM_NONCE_PREFIX`] says.
///
/// [`PROGRAM_NONCE_PREFIX`]: torngat_api::session::PROGRAM_NONCE_PREFIX
fn is_a_secret(text: &str) -> bool {
    let bytes = URL_SAFE_NO_PAD.decode(text).map(Zeroizing::new);
    bytes.is_ok_and(|bytes| bytes.len() == 32)
}

/// Whether a transaction was made: `false` where one of its conditions did not hold.
fn is_written<T>(done: Result<T, StoreError>) -> Result<bool, ApiError> {
    match done {
        Ok(_) => Ok(true),
        Err(StoreError::ConditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// What is stored of `session`.
pub(super) fn encoded(session: &StoredSession) -> Result<Vec<u8>, ApiError> {
    let value = session.encode()?;
    value.ok_or_else(|| ApiError::Internal("a session is too long".into()))
}

/// The answer that gives `by` their new session `id` at `org`, whose `text` is in no other, as is the
/// `offer` to its browser.
pub(super) fn told_once(
    by: Principal,
    org: &Name,
    (id, mut text): (&str, Zeroizing<String>),
    session: &StoredSession,
    offer: Option<Offer>,
) -> Result<NewSession, ApiError> {
    let mut told = told(by, org, id, session);
    let cookie = is_web(session)
        .then(|| session_cookie(org, &text, told.session.expires_in))
        .transpose()?;
    told.token = cookie.is_none().then(|| std::mem::take(&mut *text));
    let offer = offer.map(|offer| browser::registration(org, &offer));
    Ok(NewSession {
        told,
        cookie,
        offer: offer.transpose()?,
    })
}

/// What `by` is told of their session `id` at `org`, without its text.
fn told(mut by: Principal, org: &Name, id: &str, session: &StoredSession) -> CreateSessionResponse {
    if let Principal::User(person) = &mut by {
        person.until = session.until();
    }
    CreateSessionResponse {
        token: None,
        session: session_info(id, session),
        who: tokens::who(by, org),
    }
}

/// What its holder is told of a session.
pub(super) fn session_info(id: &str, session: &StoredSession) -> SessionInfo {
    let (expire_time, renewable_until) = (session.until(), session.renewable_until());
    let now = now();
    let left = |end: OffsetDateTime| (end - now).whole_seconds().try_into().unwrap_or(0);
    SessionInfo {
        id: id.to_owned(),
        create_time: session.create_time(),
        expire_time,
        expires_in: left(expire_time),
        renewable_until,
        renewable_for: renewable_until.map(left),
        client: session.client().clone(),
        browser_bound: is_web(session)
            .then(|| session.browser().is_some_and(|b| b.bound_time().is_some())),
    }
}

pub(super) fn organization(org: &Name) -> Scope {
    Scope::Organization { org: org.clone() }
}

/// That `key` is as it was read.
pub(crate) fn as_it_was(key: Key, revision: Option<u64>) -> Condition {
    match revision {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    }
}

/// The sessions of `org` were not read: nothing was done. Logged at most once every few seconds.
fn unread(org: &Name, why: impl std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::error!(%org, error = %why, "an organization's sessions were not read: nobody \
            is signed in");
    }
    ApiError::SignInUnchecked
}

/// A new session, told this once: its token in the body, or in the cookie of a browser. The body's is
/// erased when it is dropped, sent or not.
#[derive(Debug)]
pub(crate) struct NewSession {
    told: CreateSessionResponse,
    cookie: Option<HeaderValue>,
    /// To a browser, to bind the session ([`browser`]).
    offer: Option<HeaderValue>,
}

impl NewSession {
    /// With the `name` that the local user whose it is has now, beside their uid.
    pub(super) fn named(mut self, name: &str) -> Self {
        if let WhoAmI::User { user_name, .. } = &mut self.told.who {
            *user_name = Some(name.to_owned());
        }
        self
    }
}

impl Drop for NewSession {
    fn drop(&mut self) {
        self.told.token.zeroize();
    }
}

impl IntoResponse for NewSession {
    fn into_response(self) -> Response {
        let told = Json(&self.told);
        let mut answer = (StatusCode::CREATED, [(CACHE_CONTROL, "no-store")], told).into_response();
        let cookie = self.cookie.clone().map(|cookie| (SET_COOKIE, cookie));
        answer.headers_mut().extend(cookie);
        let offer = self.offer.clone().map(|offer| (REGISTRATION, offer));
        answer.headers_mut().extend(offer);
        answer
    }
}

impl Answered for NewSession {
    const ANSWER: Answer = Show::<CreateSessionResponse>::ANSWER;
    const FORM: Form = Show::<CreateSessionResponse>::FORM;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Show::<CreateSessionResponse>::SCHEMA;
    #[cfg(feature = "describe")]
    const STATUS: &'static str = "201";

    fn holds() -> &'static str {
        Show::<CreateSessionResponse>::holds()
    }
}

/// `POST /v1/orgs/{org}/sessions`: a session for the person whom the token of their provider names, or
/// the one that they have for longer; or for the one whose code came without a token. It needs no role.
pub(crate) async fn create_session(
    exchange: Option<Extension<Exchange>>,
    stranger: Option<Extension<Stranger>>,
    Path(org): Path<Name>,
    asked: Body<Tagged<CreateSessionRequest>>,
) -> Result<NewSession, ApiError> {
    let Tagged(asked) = body(asked)?;
    let exchange = exchange
        .map(|Extension(e)| e)
        .ok_or(ApiError::Unauthenticated);
    match asked {
        CreateSessionRequest::ProviderToken { client, secret } => {
            exchange?.make(client, secret.map(Zeroizing::new)).await
        }
        CreateSessionRequest::Renewal { session } => {
            exchange?.renew(&Zeroizing::new(session)).await
        }
        CreateSessionRequest::ProviderCode {
            client,
            provider,
            code,
            code_verifier,
            nonce,
        } => {
            let sent = SentCode {
                provider,
                code: Zeroizing::new(code),
                code_verifier: Zeroizing::new(code_verifier),
                nonce,
            };
            let Some(Extension(by)) = stranger else {
                return Err(ApiError::InvalidArgument(
                    "a code comes from a browser, and without a token".into(),
                ));
            };
            code::session_by(by, org, client, sent).await
        }
    }
}

#[cfg(test)]
mod tests;
