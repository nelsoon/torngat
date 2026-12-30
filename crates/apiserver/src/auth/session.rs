//! A session (`torngatu1.…`), which a person has of the exchange ([`super::exchange`], #558), as the
//! credential of every other request, and the two routes about the caller's own. So is a switch
//! (`torngatv1.…`, [`super::switch`], #559), a session at another organization than the person's own.
//! That of a service account comes beside the key that it is bound to, and is nobody's without it.
//!
//! It is looked up under the organization in the path, by one read of its record and of that
//! organization's state, before anything is read for a decision: so nobody without a session's secret
//! takes one of the places of the decisions' reads. At most [`READS`] are made at once, a share of them
//! for one address ([`super::bounds`]).
//!
//! The record is what the caller's check rests on: when it is gone, whatever was let in with it writes
//! nothing more ([`super::proof`]). A change of the provider's settings, its stop among them, is
//! found by the decision, whose read has the provider's record too ([`still_vouched`]). So is, of a
//! switch, all that it rests on in the guest's own organization ([`crate::load::switched`]).

use axum::extract::Extension;
use axum::http::header::SET_COOKIE;
use sha2::{Digest, Sha256};
use torngat_api::Name;
use torngat_api::session::{SessionInfo, WEB_CLIENT};
use torngat_api::view::Empty;
use torngat_iam::{
    Impersonation, Owner, PersonOwner, SessionDamage, StoredSession, local_uid, session_path,
    switch_path,
};
use torngat_pki::{SessionId, SessionToken, SwitchToken};
use torngat_store::{Key, ReadSet, Versioned};

use super::bounds::{Kept, ReadPlace, UnknownKey};
use super::browser::Beside;
use super::exchange::{At, Stored, TRIES, organization, session_info};
use super::*;
use crate::answer::{Answer, Answered, Show};
use crate::crud::retry_wait;
use crate::handlers::{now, store_key};
use crate::load::switched::{By, Guest};
use crate::load::{LOAD_WITHIN, Loaded};
use crate::shape::Form;
use crate::tenancy::{read_state, state_key};
use crate::tokens::{SignIn, SignedInBy};
use crate::web::no_cookies;
use zeroize::Zeroizing;

/// Reads of sessions at once in one program: past them, `503` to come again. Chosen, not measured.
pub const READS: usize = 64;

/// The text of a session, as a bearer or a cookie has it.
#[derive(Debug)]
pub(crate) enum SentToken {
    /// Of a session of the organization's own people.
    Own(SessionToken),
    /// Of a switch.
    Switch(SwitchToken),
}

impl SentToken {
    /// `None`: it is neither.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let own = SessionToken::parse(text).map(Self::Own);
        own.or_else(|_| SwitchToken::parse(text).map(Self::Switch))
            .ok()
    }

    fn session(&self) -> &SessionToken {
        match self {
            Self::Own(session) => session,
            Self::Switch(switch) => &switch.session,
        }
    }

    fn encode(&self) -> Zeroizing<String> {
        match self {
            Self::Own(session) => session.encode(),
            Self::Switch(switch) => switch.encode(),
        }
    }
}

/// The bearer of a request or the session's cookie, and the organization in its path.
#[derive(Debug, Clone)]
pub(super) struct Sent {
    /// `None`: it is no session, so nobody's.
    token: Option<Arc<SentToken>>,
    /// What came beside it, in a cookie.
    cookie: Option<Beside>,
    /// The key that the connection proved, beside a switch alone.
    key: Option<Proved>,
    /// Whether its secret is enough: it is sent to be ended ([`end_current`]), or by the browser that binds
    /// it ([`super::browser`]), and for nothing else.
    alone: bool,
    org: Name,
    by: SignIn,
}

/// A key that a connection proved, and the address it came from.
#[derive(Debug, Clone, Copy)]
pub(super) struct Proved {
    pub(super) key: AdminFingerprint,
    pub(super) address: Option<IpAddr>,
}

/// Why nobody comes with a session.
pub(super) enum NotIn {
    /// None is stored under its name.
    Gone,
    Why(ApiError),
}

impl From<ApiError> for NotIn {
    fn from(why: ApiError) -> Self {
        Self::Why(why)
    }
}

impl From<NotIn> for ApiError {
    fn from(why: NotIn) -> Self {
        match why {
            NotIn::Gone => Self::Unauthenticated,
            NotIn::Why(why) => why,
        }
    }
}

/// The session that a caller came with.
#[derive(Debug)]
pub(super) struct Open {
    /// Its name, which is no secret.
    pub(super) id: SessionId,
    pub(super) stored: StoredSession,
    /// Of a switch, what it rests on elsewhere.
    pub(super) guest: Option<Arc<Guest>>,
}

/// Why nothing was found of a credential.
pub(super) enum Unread {
    /// Too many such reads run already.
    Busy,
    /// The store did not answer.
    NotNow(String),
    /// The organization's state cannot be read.
    State,
}

/// The uid of the organization `org`, if it is there, and what `key` holds, a credential's record in
/// it: as the store has both now, in one view. `place` is held until the read ends; `None`: there was none.
pub(super) async fn read(
    state: &AppState,
    org: &Name,
    key: Key,
    place: Option<ReadPlace>,
) -> Result<(Option<Uuid>, Option<Versioned>), Unread> {
    let not_now = |e: &dyn std::fmt::Display| Unread::NotNow(e.to_string());
    let place = place.ok_or(Unread::Busy)?;
    let of = organization(org);
    let its_state = state_key(&of).map_err(|e| not_now(&e))?;
    let set = ReadSet::new(vec![its_state, key], Vec::new()).map_err(|e| not_now(&e))?;
    let (state, by) = (state.clone(), tokio::time::Instant::now() + LOAD_WITHIN);
    // In a task of its own, with its place: a caller that goes away does not end the read.
    let read = async move { (state.seam.read_set(set, by).await, place) };
    let (read, _place) = tokio::spawn(read).await.map_err(|e| not_now(&e))?;
    let mut values = read.map_err(|e| not_now(&e))?.keys.into_iter();
    let mut next = || values.next().flatten();
    let there = next().map(|v| read_state(&of, &v)).transpose();
    let there = there.map_err(|_| Unread::State)?;
    let owner = there.filter(|s| !matches!(s.state, Life::Gone(_)));
    Ok((owner.map(|s| s.uid), next()))
}

impl Sent {
    pub(super) fn new(
        token: Option<SentToken>,
        cookie: Option<Beside>,
        alone: bool,
        org: Name,
        by: SignIn,
    ) -> Self {
        let token = token.map(Arc::new);
        Self {
            token,
            cookie,
            key: None,
            alone,
            org,
            by,
        }
    }

    /// The switch `token`, on a connection that proved `key`.
    pub(super) fn by_key(token: SentToken, key: Proved, org: Name, by: SignIn) -> Self {
        let key = Some(key);
        // One of a service is not renewed: ended, it is over.
        let alone = false;
        Self {
            key,
            ..Self::new(Some(token), None, alone, org, by)
        }
    }

    /// The same once its request was let in ([`Beside::let_in`]).
    pub(super) fn let_in(self) -> Self {
        Self {
            cookie: self.cookie.map(Beside::let_in),
            ..self
        }
    }

    /// The key that came beside it.
    pub(super) fn key(&self) -> Option<&AdminFingerprint> {
        self.key.as_ref().map(|proved| &proved.key)
    }

    /// Of a cookie, or of a session beside a key, it, as it is remembered when there is no such session.
    /// Any other bearer is a guess each time.
    pub(super) fn unknown(&self) -> Option<UnknownKey> {
        let is_kept = self.cookie.is_some() || self.key.is_some();
        let token = self.token.as_ref().filter(|_| is_kept)?;
        Some(UnknownKey {
            key: Kept::Session(Sha256::digest(token.encode().as_bytes()).into()),
            org: self.org.clone(),
        })
    }

    /// Whose session it is, as the store has it now. `401` without a reason unless its secret held;
    /// `503` while that cannot be told. A session of the web interface is one in its cookie alone, and
    /// only such a one is: a text copied out of a browser is no bearer. A service account's is one beside
    /// its own key alone, and a person's beside none: to any other key nothing more is told of it. One that
    /// its browser binds needs a pass beside its cookie. One that lets nobody in until it is renewed can
    /// still be ended.
    pub(super) async fn check(&self, state: &AppState) -> Result<Caller, NotIn> {
        for _ in 0..TRIES {
            if let Some(caller) = self.look(state).await? {
                return Ok(caller);
            }
        }
        Err(ApiError::SignInUnchecked.into())
    }

    /// One try of [`Self::check`]. `None`: the session changed since it was read.
    async fn look(&self, state: &AppState) -> Result<Option<Caller>, NotIn> {
        let sent = self.token.as_deref().ok_or(ApiError::Unauthenticated)?;
        let token = sent.session();
        let of_super_admin =
            matches!(sent, SentToken::Own(_)) && passkey::is_its(token.id(), &self.org);
        let key = match sent {
            SentToken::Own(_) if of_super_admin => passkey::session_key(&self.org)?,
            SentToken::Own(_) => {
                let (keyspace, path) = session_path(&self.org, token.id());
                store_key(keyspace, &path)?
            }
            SentToken::Switch(switch) => {
                let (keyspace, path) = switch_path(&self.org, &switch.home, token.id());
                store_key(keyspace, &path)?
            }
        };
        let read = read(state, &self.org, key.clone(), self.by.session_read()).await;
        let (owner, found) = read.map_err(|e| match e {
            Unread::Busy => ApiError::SignInUnchecked,
            Unread::NotNow(why) => self.unread(why),
            Unread::State => {
                self.unread("its state cannot be read");
                ApiError::SignInUnreadable
            }
        })?;
        let revision = found.as_ref().map(|v| v.revision);
        let is_gone = owner.is_none() || found.is_none();
        let stored = owner.zip(found).and_then(|(uid, v)| {
            let (id, value) = (token.id(), &v.value);
            let read = match sent {
                SentToken::Own(_) => StoredSession::decode(Owner::Organization(uid), id, value),
                SentToken::Switch(switch) => {
                    StoredSession::decode_switch(uid, &switch.home, id, value)
                }
            };
            match read {
                Ok(session) => Some(session),
                // In the one place of the super admin's session, another is a newer sign-in's.
                Err(SessionDamage::AnotherHolder) if of_super_admin => None,
                Err(e) => {
                    self.damaged(&e);
                    None
                }
            }
        });
        // The same work whether or not there is one.
        let proved = token.proves(stored.as_ref().map(StoredSession::secret_sha256));
        let stored = stored.filter(|s| {
            let bound_to = s.service().map(|switch| switch.key);
            proved && is_web(s) == self.cookie.is_some() && bound_to.as_ref() == self.key()
        });
        let Some(stored) = stored else {
            return Err(match is_gone {
                true => NotIn::Gone,
                false => ApiError::Unauthenticated.into(),
            });
        };
        // One made in the future was not made here: with a time of its own it would last as long as it says.
        let at = now();
        let ended = match self.alone {
            true => stored.is_over(at),
            false => stored.ended(at),
        };
        if ended || stored.create_time() > at.saturating_add(torngat_oidc::LEEWAY) {
            return Err(ApiError::SessionEnded.into());
        }
        let (stored, revision) = match self.cookie.as_ref().filter(|_| !self.alone) {
            Some(beside) => {
                let at = (&self.org, &key, token.id());
                let home = match sent {
                    SentToken::Own(_) => None,
                    SentToken::Switch(switch) => Some(&switch.home),
                };
                let admits = beside.admits(state, at, home, stored, revision).await?;
                let Some(admitted) = admits else {
                    return Ok(None);
                };
                admitted
            }
            None => (stored, revision),
        };
        let is_switch = matches!(sent, SentToken::Switch(_));
        let (principal, vouched) = match stored.service() {
            Some(switch) => (acting(switch), None),
            None => {
                let person = stored.person().ok_or(ApiError::Unauthenticated)?;
                let vouched = Vouched {
                    issued: stored.token_iat(),
                    generation: stored.provider_generation(),
                    by: SignedInBy::asked(self.cookie.is_some()),
                    of_secret: None,
                };
                (Principal::User(person), Some(vouched))
            }
        };
        let at = owner.zip(revision).filter(|_| is_switch);
        let guest = at.and_then(|at| self.guest(&stored, &principal, at));
        if guest.is_none() && is_switch {
            return Err(ApiError::Unauthenticated.into());
        }
        Ok(Some(Caller {
            principal,
            checked: Some(Stamp { key, revision }),
            vouched,
            session: Some(Arc::new(Open {
                id: token.id().clone(),
                stored,
                guest: guest.map(Arc::new),
            })),
            key_ends: None,
        }))
    }

    /// Of the switch `stored`, whose record has the `revision`, by `principal` at the organization with the
    /// uid `at_uid`: what the decision reads of their own. `None`: it is no switch.
    fn guest(
        &self,
        stored: &StoredSession,
        principal: &Principal,
        (at_uid, revision): (Uuid, u64),
    ) -> Option<Guest> {
        let (home, home_uid, by) = match principal {
            Principal::User(person) => {
                let PersonOwner::Organization { name, uid } = &person.owner else {
                    return None;
                };
                let by = By::Person {
                    session: stored.home()?,
                    provider: person.provider.clone(),
                    provider_uid: person.provider_uid,
                    provider_generation: stored.provider_generation(),
                    local: local_uid(person.subject.as_str())
                        .filter(|_| person.provider_uid == *uid),
                };
                (name.clone(), *uid, by)
            }
            Principal::ServiceAccount { account, .. } => {
                let acts = account.acting_for.clone()?;
                let by = By::Service {
                    switch: stored.service()?,
                    address: self.key?.address,
                };
                (acts.organization, acts.organization_uid, by)
            }
            Principal::AdminKey { .. } | Principal::Support { .. } => return None,
        };
        Some(Guest {
            home,
            home_uid,
            at: self.org.clone(),
            at_uid,
            revision,
            by,
        })
    }

    /// Logged at most once every few seconds: every request finds it so while it lasts.
    fn unread(&self, why: impl std::fmt::Display) -> ApiError {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if due(&LAST) {
            tracing::error!(org = %self.org, error = %why, "a session was not read: refused for now");
        }
        ApiError::SignInUnchecked
    }

    /// A stored session that lets nobody in. Whoever sent its name may not know its secret.
    fn damaged(&self, why: &SessionDamage) {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if due(&LAST) {
            tracing::warn!(org = %self.org, error = %why, "a stored session lets nobody in");
        }
    }
}

/// The caller that `switch` makes: the account, with the service that acts as it.
pub(super) fn acting(switch: Impersonation) -> Principal {
    Principal::ServiceAccount {
        account: switch.account,
        key: switch.key_name,
    }
}

/// Whether `session` is the web interface's.
pub(super) fn is_web(session: &StoredSession) -> bool {
    session.client().as_str() == WEB_CLIENT
}

/// Refuses who came by a provider that has other settings now than they signed in under: stopped,
/// everybody signed out, or gone; and the super admin unless it is open by the code that it had
/// answered then ([`Loaded::opened_by`]); and a guest unless all that their switch rests on in their own
/// organization, and between the two, is as it was ([`Loaded::at_home`]). In the view of the decision that
/// `read` is for; nothing to say where that read neither.
pub(super) fn still_vouched(caller: &Caller, read: &Loaded) -> Result<(), ApiError> {
    if read.nodes.is_empty() {
        return Ok(());
    }
    let session = caller.session.as_ref();
    let holds = match session.and_then(|open| open.stored.answered_code()) {
        Some(code) => read.opened_by.as_deref() == Some(code),
        None if caller.guest().is_some() => read.at_home.as_ref().is_some_and(|h| h.holds),
        // By a key: its record vouches.
        None => caller
            .vouched
            .is_none_or(|by| read.provider_generation == Some(by.generation)),
    };
    holds.then_some(()).ok_or(ApiError::SessionEnded)
}

/// The caller's own session, for the routes about it.
#[derive(Debug, Clone)]
pub(crate) struct Current {
    state: AppState,
    open: Arc<Open>,
    org: Name,
    org_uid: uuid::Uuid,
    /// The record as it was read.
    record: Stamp,
}

impl Current {
    /// `None`: they came with none.
    pub(super) fn of(state: &AppState, caller: &Caller) -> Option<Self> {
        let open = caller.session.clone()?;
        let (org, org_uid) = match (&open.guest, &caller.principal) {
            (Some(guest), _) => (&guest.at, guest.at_uid),
            (None, Principal::User(person)) => match &person.owner {
                PersonOwner::Organization { name, uid } => (name, *uid),
                PersonOwner::Platform => return None,
            },
            (None, _) => return None,
        };
        Some(Self {
            state: state.clone(),
            org: org.clone(),
            org_uid,
            open,
            record: caller.checked.clone()?,
        })
    }

    /// Removes it, with the organization's count, also when it was renewed since it was checked. One that is
    /// gone already is ended too, and so is each one of an organization that is: what is left of those
    /// goes with it, and no count is written. The super admin's is in no count, and a newer sign-in's
    /// has its key: that one stays. The log says that it was ended `by`.
    pub(super) async fn end(&self, by: &str) -> Result<(), ApiError> {
        let of_super_admin = self.open.stored.answered_code().is_some();
        let guest = self.open.guest.as_deref();
        let at = At {
            org: &self.org,
            uid: self.org_uid,
            // Which of the others are over is not asked.
            switches: guest.map(|guest| (&guest.home, 0)),
        };
        let stored = Stored::new(&self.state, at);
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            let (found, _) = stored
                .read(vec![self.record.key.clone()], Vec::new())
                .await?;
            let there = found.at(&self.record.key);
            let there = there.filter(|_| found.is_of(&self.org, self.org_uid));
            let Some(there) = there else {
                return Ok(());
            };
            let is_ended = if of_super_admin {
                let owner = Owner::Organization(self.org_uid);
                match StoredSession::decode(owner, &self.open.id, &there.value) {
                    Ok(_) => passkey::end(&self.state, &self.record.key, there.revision).await?,
                    Err(SessionDamage::AnotherHolder) => return Ok(()),
                    Err(e) => {
                        tracing::error!(org = %self.org, error = %e, "a session was not ended");
                        return Err(ApiError::SessionNotEnded);
                    }
                }
            } else {
                // Its key has its id, so what is there is it.
                match found.sessions().and_then(|n| n.checked_sub(1)) {
                    Some(left) => {
                        let gone = vec![self.record.key.clone()];
                        stored.commit(&found, left, None, gone).await?
                    }
                    None => {
                        stored.count_again(&found).await?;
                        false
                    }
                }
            };
            if is_ended {
                let (session, org) = (self.open.id.id(), &self.org);
                tracing::info!(session, %org, "a session was ended by {by}");
                return Ok(());
            }
        }
        Err(ApiError::SessionNotEnded)
    }
}

/// `GET /v1/orgs/{org}/sessions/current`: the session that the request came with.
pub(crate) async fn get_current(Extension(current): Extension<Current>) -> Show<SessionInfo> {
    Show(session_info(current.open.id.id(), &current.open.stored))
}

/// `DELETE /v1/orgs/{org}/sessions/current`: ends it. No request is let in with it from the commit
/// on, and what was let in before writes nothing more. A browser is told to forget its cookies, here
/// alone: anywhere else, a late answer could take away the cookie of a newer sign-in.
pub(crate) async fn end_current(
    Extension(current): Extension<Current>,
) -> Result<SignedOut, ApiError> {
    let web = is_web(&current.open.stored);
    let forget = web.then(|| no_cookies(&current.org)).transpose()?;
    current.end("its holder").await.map(|()| SignedOut(forget))
}

/// Nothing, and what takes a browser's cookies away.
#[derive(Debug)]
pub(crate) struct SignedOut(Option<[HeaderValue; 2]>);

impl IntoResponse for SignedOut {
    fn into_response(self) -> Response {
        let mut answer = Show(Empty {}).into_response();
        for cookie in self.0.into_iter().flatten() {
            answer.headers_mut().append(SET_COOKIE, cookie);
        }
        answer
    }
}

impl Answered for SignedOut {
    const ANSWER: Answer = Show::<Empty>::ANSWER;
    const FORM: Form = Show::<Empty>::FORM;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Show::<Empty>::SCHEMA;

    fn holds() -> &'static str {
        Show::<Empty>::holds()
    }
}
