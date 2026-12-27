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

use std::collections::HashMap;

use axum::Json;
use axum::extract::Extension;
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::session::{CreateSessionRequest, CreateSessionResponse, SessionInfo, WEB_CLIENT};
use torngat_api::tenancy::{Organization, OrganizationSpec, OrganizationStatus};
use torngat_iam::{
    NewSessionError, Owner, Person, PersonOwner, SessionCount, SignIn, StoredSession,
    session_count_path, session_path,
};
use torngat_oidc::Refusal;
use torngat_pki::{Holder, SessionId, SessionToken};
use torngat_store::{
    Condition, Key, Operation, Prefix, ReadSet, Rows, StoreError, Transaction, Versioned,
};
use zeroize::Zeroize;

use super::proof::Again;
use super::session::is_web;
use super::*;
use crate::answer::{Answer, Answered, Show};
use crate::crud::retry_wait;
use crate::handlers::{body, now, store_key};
use crate::load::LOAD_WITHIN;
use crate::merge::Tagged;
use crate::shape::Form;
use crate::tenancy::{Body, find, read_state, state_key};
use crate::web::session_cookie;

/// Exchanges at once in one organization. They end one after another on its count in any case: a few
/// keep the tries few. Chosen, not measured, as [`AT_ONCE`] is.
pub const AT_ONCE_IN_ORGANIZATION: usize = 4;
/// Exchanges at once in one program.
pub const AT_ONCE: usize = 32;
/// Sessions of one person in an organization: one more ends the oldest, and a sign-in in a browser the
/// oldest of a browser alone, as a website can make one begin.
pub const MAX_SESSIONS_PER_PERSON: usize = 8;
/// Sessions of an organization, those that ended and are not yet removed too.
pub const MAX_SESSIONS: u32 = 4096;
/// Of those, the last ones, which only people with a role on the organization itself get: a provider
/// that vouches for strangers does not keep out who can stop it.
pub const KEPT_FOR_ROLES: u32 = 256;
/// Rows of other people read to find sessions that ended, and how many of those are removed: with a
/// person's own, one transaction holds them ([`torngat_store::MAX_OPERATIONS`]).
const LOOKED_AT: usize = 32;
const REMOVED: usize = 5;
/// Exchanges let in at once and not answered yet, in one organization and in one program: a part of
/// the places of the whole API ([`crate::places`]), which slow bodies would fill. Chosen, not measured.
pub const ARRIVING_IN_ORGANIZATION: usize = 16;
pub const ARRIVING: usize = 64;
/// How long one exchange may hold its place.
const MADE_WITHIN: Duration = Duration::from_secs(10);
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
    arriving: Places,
    /// Of those being made.
    made: Places,
}

impl Default for Exchanges {
    fn default() -> Self {
        Self {
            arriving: Places::new(ARRIVING_IN_ORGANIZATION, ARRIVING),
            made: Places::new(AT_ONCE_IN_ORGANIZATION, AT_ONCE),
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

    /// Only for a person whose token held: so `org` is an organization that is there.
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

/// What one try read, in one view of the store.
pub(super) struct Found {
    state: Option<Versioned>,
    /// The one record that the try rests on: the provider's, or the session's own.
    record: Stamp,
    count: Option<Versioned>,
}

impl Found {
    /// Whether the organization `org` with the `uid` is there, and no other under its name.
    pub(super) fn is_of(&self, org: &Name, uid: uuid::Uuid) -> bool {
        let state = self.state.as_ref();
        let state = state.and_then(|v| read_state(&organization(org), v).ok());
        state.is_some_and(|s| s.uid == uid && !matches!(s.state, Life::Gone(_)))
    }

    /// Whether the record is as it was read before.
    pub(super) fn has(&self, record: &Stamp) -> bool {
        self.record == *record
    }

    /// How many sessions the organization has; `None`: nobody can tell from the count.
    pub(super) fn sessions(&self) -> Option<u32> {
        let count = SessionCount::decode(&self.count.as_ref()?.value).ok()?;
        Some(count.0)
    }
}

/// The sessions of an organization in the store: the one place that reads them together with their
/// count, and that writes either.
pub(super) struct Stored<'a> {
    state: &'a AppState,
    org: &'a Name,
}

impl<'a> Stored<'a> {
    pub(super) fn new(state: &'a AppState, org: &'a Name) -> Self {
        Self { state, org }
    }

    /// The organization's state and count, the record at `record`, and what is under `own`.
    pub(super) async fn read(
        &self,
        record: &Key,
        own: Vec<Prefix>,
    ) -> Result<(Found, Rows), ApiError> {
        let state = state_key(&organization(self.org))?;
        let set = ReadSet::new(vec![state, record.clone(), count_key(self.org)?], own)?;
        let until = tokio::time::Instant::now() + LOAD_WITHIN;
        let read = self.state.seam.read_set(set, until).await;
        let read = read.map_err(|e| unread(self.org, e))?;
        let mut values = read.keys.into_iter();
        let mut next = || values.next().flatten();
        let found = Found {
            state: next(),
            record: Stamp {
                key: record.clone(),
                revision: next().map(|v| v.revision),
            },
            count: next(),
        };
        let own = read.prefixes.into_iter().next().unwrap_or_default();
        Ok((found, own))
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
        let revision = |v: &Option<Versioned>| v.as_ref().map(|v| v.revision);
        let count_key = count_key(self.org)?;
        let state = state_key(&organization(self.org))?;
        let mut conditions = vec![
            as_it_was(state, revision(&found.state)),
            as_it_was(found.record.key.clone(), found.record.revision),
            as_it_was(count_key.clone(), revision(&found.count)),
        ];
        let mut operations = vec![Operation::Put {
            key: count_key,
            value: SessionCount(count).encode()?,
        }];
        if let Some((key, value)) = new {
            conditions.push(Condition::Absent { key: key.clone() });
            operations.push(Operation::Put { key, value });
        }
        operations.extend(removed.into_iter().map(|key| Operation::Delete { key }));
        let txn = Transaction::new(conditions, operations);
        match self.state.seam.transact(txn).await {
            Ok(_) => Ok(true),
            Err(StoreError::ConditionFailed { .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Makes the count from the sessions there are, while the one that `found` holds cannot be used.
    /// When something changed meanwhile, nothing is written.
    pub(super) async fn count_again(&self, found: &Found) -> Result<(), ApiError> {
        if found.count.is_some() {
            tracing::warn!(org = %self.org, "the count of an organization's sessions is damaged: \
                they are counted again");
        }
        let all = sessions_under(self.org, &[])?;
        let (mut sessions, mut after) = (0, None);
        loop {
            let page = self.state.seam.list(&all, after.as_ref(), PAGE).await;
            let page = page.map_err(|e| unread(self.org, e))?;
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
            _arriving: arriving,
        })
    }

    /// A session for the person, and what its holder is told.
    async fn make(&self, client: Name) -> Result<NewSession, ApiError> {
        let tokens = self.gate.tokens.as_ref();
        let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
        let by = SignedInNow::of(&self.caller)?;
        let web = client.as_str() == WEB_CLIENT;
        if web && !self.of_browser {
            return Err(ApiError::OtherOrigin);
        }
        // A provider's token of one kind of sign-in is worth nothing to a thief at the other, and a
        // browser gets no session that a script could read. One of the web interface's is for the client
        // that the provider's record has for it, and not for the command line's in a page.
        if by.vouched.by != SignedInBy::asked(web) || web != self.of_browser {
            return Err(ApiError::FailedPrecondition(
                "this sign-in is of another kind of client: sign in again".into(),
            ));
        }
        let places = &tokens.exchanges().made;
        let _place = places.take(by.org)?;
        // Boxed: with the time limit around it, the future is nested too deep for the compiler.
        let made = tokio::time::timeout(MADE_WITHIN, Box::pin(self.tries(client)));
        made.await.unwrap_or(Err(ApiError::SignInBusy))
    }

    async fn tries(&self, client: Name) -> Result<NewSession, ApiError> {
        let mut caller = self.caller.clone();
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            if let Some((token, session)) = self.once(&mut caller, &client).await? {
                return self.answer(caller.principal, token, &session);
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// One try. `None`: something it rests on changed, or the sessions had to be counted; `caller` is
    /// then who the token names now.
    async fn once(
        &self,
        caller: &mut Caller,
        client: &Name,
    ) -> Result<Option<(SessionToken, StoredSession)>, ApiError> {
        let by = SignedInNow::of(caller)?;
        let holder = Holder::person(by.person.provider_uid, by.person.subject.as_str());
        let (part, rest) = holder.parts();
        let own = sessions_under(by.org, &[part, rest])?;
        let stored = Stored::new(&self.gate.state, by.org);
        let (found, own_rows) = stored.read(&by.record.key, vec![own.clone()]).await?;
        if !found.is_of(by.org, by.uid) || !found.has(by.record) {
            // Who the token names, by the records as they are: refused when it is nobody now, or a
            // person of another provider.
            *caller = self.caller.same(self.again.check().await?)?;
            return Ok(None);
        }
        let Some(count) = found.sessions() else {
            stored.count_again(&found).await?;
            return Ok(None);
        };

        let web = client.as_str() == WEB_CLIENT;
        let lasts = match web {
            true => match self.web_session(&by).await? {
                None => return Ok(None),
                lasts => lasts,
            },
            false => None,
        };

        let now = now();
        let from = SignIn {
            person: by.person,
            token_iat: by.vouched.issued,
            provider_generation: by.vouched.generation,
            lasts,
        };
        let made = StoredSession::make(&from, client.clone(), now);
        let (token, session) = made.map_err(|e| match e {
            // Within the minute that a token is accepted for after its end.
            NewSessionError::Ended => ApiError::TokenRefused(Refusal::TokenExpired),
            e => ApiError::Internal(e.to_string()),
        })?;
        let id = token.id();

        let (mut ended, oldest) = no_longer_kept(&by, own_rows, web, now)?;
        // Read after the count: a session removed since is not in it or moved the count, and the
        // write then fails. The part is one in 256, by what is random in the new session's name.
        let part = sessions_under(by.org, &[&id.id()[..2]])?;
        let others = self.gate.state.seam.list(&part, None, LOOKED_AT).await;
        let others = others.map_err(|e| unread(by.org, e))?;
        ended.extend(ended_of(&by, others, Some(&own), now));

        let going = (ended.len() + oldest.len()) as u32;
        let Some(kept) = count.checked_sub(going) else {
            // It says fewer than there are.
            stored.count_again(&found).await?;
            return Ok(None);
        };
        // One in the place of an older one of theirs takes no other.
        let full = oldest.is_empty()
            && (kept >= MAX_SESSIONS
                || kept >= MAX_SESSIONS - KEPT_FOR_ROLES
                    && match self.has_a_role(caller, &by, &found).await? {
                        Some(has) => !has,
                        None => return Ok(None),
                    });
        if full {
            if ended.is_empty() {
                ended = self.more_ended(&by, &id.id()[..2], now).await?;
            }
            if ended.is_empty() {
                return Err(ApiError::SessionsFull);
            }
            // Those that ended go although nobody gets in yet: they would fill it for good. None that
            // still lets somebody in does.
            let left = count - ended.len() as u32;
            stored.commit(&found, left, None, ended).await?;
            return Ok(None);
        }

        let (keyspace, path) = session_path(by.org, id);
        let key = store_key(keyspace, &path)?;
        let value = session.encode()?;
        let value = value.ok_or_else(|| ApiError::Internal("a session is too long".into()))?;
        ended.extend(oldest);
        let new = Some((key, value));
        let made = stored.commit(&found, kept + 1, new, ended).await?;
        Ok(made.then_some((token, session)))
    }

    /// How long the organization lets a session of the web interface last, as it says now. `None`: it
    /// is another one, or gone.
    async fn web_session(&self, by: &SignedInNow<'_>) -> Result<Option<time::Duration>, ApiError> {
        let of = organization(by.org);
        let found = find::<OrganizationSpec, OrganizationStatus>(&self.gate.state, &of).await;
        let found: Organization = match found {
            Ok(found) => found,
            Err(ApiError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(unread(by.org, e)),
        };
        let lasts = time::Duration::seconds(found.spec.web_session().into());
        Ok((found.metadata.uid == by.uid).then_some(lasts))
    }

    /// Sessions of the organization that ended, [`REMOVED`] at most, looked for in [`PAGES`] pages from
    /// the part `from` on, and from the first again after the last.
    async fn more_ended(
        &self,
        by: &SignedInNow<'_>,
        from: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<Key>, ApiError> {
        let all = sessions_under(by.org, &[])?;
        let mut after = Some(store_key(
            "iam",
            &["orgs", by.org.as_str(), "sessions", from],
        )?);
        for _ in 0..PAGES {
            let page = self.gate.state.seam.list(&all, after.as_ref(), PAGE).await;
            let page = page.map_err(|e| unread(by.org, e))?;
            let more = page.last().filter(|_| page.len() == PAGE);
            after = more.map(|(key, _)| key.clone());
            let ended = ended_of(by, page, None, now);
            if !ended.is_empty() {
                return Ok(ended);
            }
        }
        Ok(Vec::new())
    }

    /// Whether the person has a role on the organization itself, a custom one too: one that reads it,
    /// as every predefined one does. The deny rules are left out: one takes a permission away and not the
    /// role, and one that cannot be read must not keep out who deletes it. `None`: what they were checked
    /// against, or the organization, changed since `found`. It refuses nobody a request, so it is neither
    /// counted nor logged as that.
    async fn has_a_role(
        &self,
        caller: &Caller,
        by: &SignedInNow<'_>,
        found: &Found,
    ) -> Result<Option<bool>, ApiError> {
        let (state, evaluator) = (&self.gate.state, &self.gate.evaluator);
        let who = evaluator.who(&caller.principal);
        let (on, checked) = (organization(by.org), caller.checked.as_ref());
        let loads = &state.loads;
        let read = loads.read(&state.seam, &who, &on, checked, true, None);
        let mut read = read.await?;
        read.facts.rules = Some(Vec::new());
        let now = read.nodes.first().and_then(|n| n.stamp.revision);
        if read.checked.as_ref() != checked || now != found.state.as_ref().map(|v| v.revision) {
            return Ok(None);
        }
        let (reads, on) = (Permission::TenancyOrganizationsGet, On::Node(on));
        let unchecked = |e: &dyn std::fmt::Display| {
            tracing::error!(org = %by.org, error = %e, "a role could not be checked");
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

    fn answer(
        &self,
        by: Principal,
        token: SessionToken,
        session: &StoredSession,
    ) -> Result<NewSession, ApiError> {
        let (id, client) = (token.id().id(), session.client());
        let (person, source) = (by.name(), self.source);
        tracing::info!(%person, session = id, %client, ?source, "signed in: a session was made");
        let org = SignedInNow::of(&self.caller)?.org;
        told_once(by, org, &token, session)
    }
}

/// The answer that gives `by` their new session at `org`, whose text is in no other.
pub(super) fn told_once(
    mut by: Principal,
    org: &Name,
    token: &SessionToken,
    session: &StoredSession,
) -> Result<NewSession, ApiError> {
    let told = session_info(token.id().id(), session);
    let mut text = token.encode();
    let cookie = is_web(session)
        .then(|| session_cookie(org, &text, told.expires_in))
        .transpose()?;
    if let Principal::User(person) = &mut by {
        person.until = told.expire_time;
    }
    Ok(NewSession {
        told: CreateSessionResponse {
            token: cookie.is_none().then(|| std::mem::take(&mut *text)),
            session: told,
            who: tokens::who(by),
        },
        cookie,
    })
}

/// What its holder is told of a session.
pub(super) fn session_info(id: &str, session: &StoredSession) -> SessionInfo {
    let expire_time = session.expire_time();
    let left = (expire_time - now()).whole_seconds();
    SessionInfo {
        id: id.to_owned(),
        create_time: session.create_time(),
        expire_time,
        expires_in: left.try_into().unwrap_or(0),
        client: session.client().clone(),
    }
}

pub(super) fn organization(org: &Name) -> Scope {
    Scope::Organization { org: org.clone() }
}

/// The sessions of `org` whose holder begins with `below`: all, one part in 256, one person's.
fn sessions_under(org: &Name, below: &[&str]) -> Result<Prefix, ApiError> {
    let below = below.iter().copied();
    let all = Prefix::new(
        "iam",
        ["orgs", org.as_str(), "sessions"].into_iter().chain(below),
    );
    all.map_err(|e| ApiError::Internal(e.to_string()))
}

fn count_key(org: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = session_count_path(org);
    store_key(keyspace, &path)
}

/// That `key` is as it was read.
pub(crate) fn as_it_was(key: Key, revision: Option<u64>) -> Condition {
    match revision {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    }
}

/// The session stored at `key`; `None`: one that the gate lets nobody in with.
fn session_at(by: &SignedInNow<'_>, key: &Key, v: &Versioned) -> Option<StoredSession> {
    let mut end = key.as_str().rsplit('/');
    let (id, rest, part) = (end.next()?, end.next()?, end.next()?);
    let id = SessionId::parse(&format!("{part}{rest}"), id).ok()?;
    StoredSession::decode(Owner::Organization(by.uid), &id, &v.value).ok()
}

fn is_over(by: &SignedInNow<'_>, key: &Key, v: &Versioned, now: OffsetDateTime) -> bool {
    session_at(by, key, v).is_none_or(|s| s.ended(now))
}

/// Those of `rows` that are over, [`REMOVED`] at most, and none under `but`: the person's own are
/// counted by themselves.
fn ended_of(
    by: &SignedInNow<'_>,
    rows: Rows,
    but: Option<&Prefix>,
    now: OffsetDateTime,
) -> Vec<Key> {
    let over = rows
        .into_iter()
        .filter(|(key, v)| !but.is_some_and(|own| key.has_prefix(own)) && is_over(by, key, v, now));
    over.map(|(key, _)| key).take(REMOVED).collect()
}

/// Of the person's own sessions, those to remove for one more: those that are over, and the oldest
/// others past [`MAX_SESSIONS_PER_PERSON`], of a browser alone when the new one is (`web`). No more than
/// that many in all: there never are.
fn no_longer_kept(
    by: &SignedInNow<'_>,
    own: Rows,
    web: bool,
    now: OffsetDateTime,
) -> Result<(Vec<Key>, Vec<Key>), ApiError> {
    // `None`, for one that is over, comes first.
    let mut own: Vec<_> = own
        .into_iter()
        .map(|(key, v)| {
            let going = session_at(by, &key, &v).filter(|s| !s.ended(now));
            (going.map(|s| (s.create_time(), is_web(&s))), key)
        })
        .collect();
    own.sort();
    let lasting = own.split_off(own.partition_point(|(made, _)| made.is_none()));
    let past = (lasting.len() + 1).saturating_sub(MAX_SESSIONS_PER_PERSON);
    let may_go = lasting
        .into_iter()
        .filter(|(made, _)| !web || made.is_some_and(|(_, of_web)| of_web));
    let oldest: Vec<_> = may_go.map(|(_, key)| key).take(past).collect();
    if oldest.len() < past {
        return Err(ApiError::PersonSessionsFull);
    }
    let ended = own.into_iter().map(|(_, key)| key);
    let ended = ended.take(MAX_SESSIONS_PER_PERSON.saturating_sub(oldest.len()));
    Ok((ended.collect(), oldest))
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

/// `POST /v1/orgs/{org}/sessions`: a session for the person whom the token of their provider names.
/// It needs no role.
pub(crate) async fn create_session(
    Extension(exchange): Extension<Exchange>,
    asked: Body<Tagged<CreateSessionRequest>>,
) -> Result<NewSession, ApiError> {
    let Tagged(CreateSessionRequest::ProviderToken { client }) = body(asked)?;
    exchange.make(client).await
}

#[cfg(test)]
mod tests;
