//! A visit (`POST /v1/orgs/{org}/visits`, #559): a session that a person of one organization has at
//! another, for the session that they have at their own, which is the one in the path.
//!
//! Both organizations must have agreed to it ([`crate::outside`]), and then it gives nothing by itself: a
//! role there does. It never outlasts the session at home, and holds only while that one does, the
//! person's provider is as it was and the agreement stands: each decision about them reads all of it
//! again ([`crate::load::visitor`]).
//!
//! It asks no permission. What it writes is on the condition that all it was judged by is as it was read:
//! the two states, the session at home, and what each organization says of the other. It writes in
//! another organization than its path's, and so do the two requests that change what one says of the
//! other ([`clear`]): there nothing but visits and the count of them. Each other organization has
//! [`MAX_VISITS`] places at the one visited, apart from the places of that one's own people and of every
//! other's.
//!
//! Whoever may not visit is told so in one way, whatever the reason: that the other organization is not
//! there, is being deleted or does not agree is not said, nor what is wrong with what is stored of it,
//! unless their own agrees. All is in one read of the same keys, so no answer is faster than another. A
//! guest and the emergency account, who visit nobody from here, are told so before their body is read or
//! any place is taken: the places are those of the sign-ins of the organization that is called.

use axum::extract::Extension;
use torngat_api::session::CreateVisitRequest;
use torngat_api::tenancy::{Organization, State as Life};
use torngat_iam::{NewSessionError, StoredSession};
use torngat_pki::VisitToken;
use torngat_store::Key;

use super::exchange::{
    At, Found, MADE_WITHIN, NewSession, Stored, TRIES, Taken, organization, told_once,
};
use super::proof::Again;
use super::session::{Open, is_web};
use super::*;
use crate::crud::retry_wait;
use crate::handlers::{body, now};
use crate::merge::Only;
use crate::outside::{agreed_since, both};
use crate::tenancy::{Body, record_key};

/// Visits of the people of one organization at another, those that ended and are not yet removed too.
/// There are at most [`torngat_api::outside::MAX_LET_IN`] times as many at one organization.
pub const MAX_VISITS: u32 = 256;

/// A person let in at their own organization by their session, to be given one at another.
#[derive(Debug, Clone)]
pub(crate) struct Visit {
    gate: Gate,
    /// The organization in the path, their own.
    org: Name,
    caller: Caller,
    at_home: AtHome,
    again: Again,
    on: On,
    /// The state of their organization, as they were let in by it.
    home: Stamp,
    source: Option<Source>,
    /// Held until the request is over.
    _arriving: Arc<Taken>,
}

/// The session that a visit is made of, a person's own at their organization, and its record.
#[derive(Debug, Clone)]
struct AtHome(Arc<Open>, Stamp);

impl AtHome {
    /// `None`: they are a guest here, or the emergency account.
    fn of(caller: &Caller) -> Option<Self> {
        let open = caller.session.clone()?;
        let is_own = open.visitor.is_none() && open.stored.answered_code().is_none();
        is_own.then_some(Self(open, caller.checked.clone()?))
    }
}

impl Visit {
    /// Of the caller of `decided`, who belongs where `on` is or is a guest there: refused, then, before
    /// they take a place of its own people.
    pub(super) fn new(
        gate: &Gate,
        again: Again,
        on: On,
        decided: Decided,
        source: Option<Source>,
    ) -> Result<Self, ApiError> {
        let tokens = gate.tokens.as_ref().ok_or(ApiError::Unauthenticated)?;
        let Decided { caller, nodes, .. } = decided;
        let home = nodes.into_iter().next().ok_or(ApiError::Unauthenticated)?;
        let (Scope::Organization { org } | Scope::Project { org, .. }) = &home.of else {
            return Err(ApiError::Unauthenticated);
        };
        let at_home = AtHome::of(&caller).ok_or_else(|| {
            tracing::info!(person = %caller.principal.name(), %org, ?source,
                "a session at another organization was refused: they have none of their own here");
            gate.state.places.denied(&caller.principal);
            ApiError::NoVisit
        })?;
        let arriving = Arc::new(tokens.exchanges().arriving.take(org)?);
        Ok(Self {
            gate: gate.clone(),
            org: org.clone(),
            caller,
            at_home,
            again,
            on,
            home: home.stamp,
            source,
            _arriving: arriving,
        })
    }

    async fn make(mut self, to: Name) -> Result<NewSession, ApiError> {
        let tokens = self.gate.tokens.as_ref();
        let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
        let _place = tokens.exchanges().made.take(&self.org)?;
        // Boxed, as the exchange's.
        let made = tokio::time::timeout(MADE_WITHIN, Box::pin(self.tries(&to)));
        made.await.unwrap_or(Err(ApiError::SignInBusy))
    }

    async fn tries(&mut self, to: &Name) -> Result<NewSession, ApiError> {
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            if let Some((token, visit)) = self.once(to).await? {
                let id = token.session.id().id();
                let (person, home, source) =
                    (self.caller.principal.name(), &token.home, self.source);
                tracing::info!(%person, %home, org = %to, session = id, client = %visit.client(),
                    ?source, "a session at another organization was made");
                let by = self.caller.principal.clone();
                return told_once(by, to, (id, token.encode()), &visit);
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// One try. `None`: something it rests on changed, or the visits had to be counted; the caller is
    /// then who they are now.
    async fn once(&mut self, to: &Name) -> Result<Option<(VisitToken, StoredSession)>, ApiError> {
        let AtHome(open, record) = &self.at_home;
        let web = is_web(&open.stored);
        let agreed = both(to, &self.org)?;
        let mut rests = vec![self.home.key.clone(), record.key.clone()];
        rests.extend(agreed.iter().cloned());
        let of = organization(to);
        // Its record says how long a session in a browser lasts there.
        let says_how_long = web.then(|| record_key(&of)).transpose()?;
        rests.extend(says_how_long.iter().cloned());
        let state = &self.gate.state;
        let unknown = At {
            org: to,
            uid: Uuid::nil(),
            visits: Some((&self.org, 0)),
        };
        let own = vec![unknown.of_person(open.id.holder())?];
        let (found, own) = Stored::new(state, unknown).read(rests, own).await?;
        if !found.has(&self.home) || !found.has(record) {
            self.look_again().await?;
            return Ok(None);
        }

        let [lets_in, lets_out] = agreed.each_ref().map(|key| found.at(key));
        let Some(since) = agreed_since((to, lets_in), (&self.org, lets_out)) else {
            return Err(self.refused(to));
        };
        let there = found.state_of(to).map_err(|_| {
            tracing::error!(org = %to, "the state of an organization cannot be read: nobody visits it");
            ApiError::SignInUnreadable
        })?;
        let Some(there) = there.filter(|s| s.state == Life::Active) else {
            return Err(self.refused(to));
        };
        let at = At {
            org: to,
            uid: there.uid,
            visits: Some((&self.org, since)),
        };
        let stored = Stored::new(state, at);
        let Some(count) = found.sessions() else {
            stored.count_again(&found).await?;
            return Ok(None);
        };

        let lasts = says_how_long.map(|key| web_session(&found, &key, to));
        let lasts = lasts.transpose()?;
        let now = now();
        let made = open.stored.visit(&open.id, there.uid, lasts, now);
        let (token, visit) = made.map_err(|e| match e {
            NewSessionError::Ended => ApiError::SessionEnded,
            NewSessionError::NoVisitor => self.refused(to),
            e => ApiError::Internal(e.to_string()),
        })?;
        let room = stored.room(&found, count, own, (&token, web), now).await?;
        let Some(room) = room else { return Ok(None) };
        let full = room.is_past(MAX_VISITS);
        let made = stored
            .add(&found, room, full, (&token, &visit), now)
            .await?;
        let home = self.org.clone();
        Ok(made.then(|| {
            (
                VisitToken {
                    home,
                    session: token,
                },
                visit,
            )
        }))
    }

    /// Who the caller is now, and their organization: refused when they are nobody there any more.
    async fn look_again(&mut self) -> Result<(), ApiError> {
        let caller = self.caller.same(self.again.check().await?)?;
        let check = || self.again.check();
        let decided = authorize(&self.gate, caller, check, None, &self.on, None).await?;
        let home = decided.nodes.into_iter().next();
        self.home = home.ok_or(ApiError::Unauthenticated)?.stamp;
        self.at_home = AtHome::of(&decided.caller).ok_or(ApiError::Unauthenticated)?;
        self.caller = decided.caller;
        Ok(())
    }

    fn refused(&self, to: &Name) -> ApiError {
        let by = &self.caller.principal;
        self.gate.state.places.denied(by);
        tracing::info!(person = %by.name(), org = %to, source = ?self.source,
            "a session at another organization was refused");
        ApiError::NoVisit
    }
}

/// How long the organization `org`, whose record is at `key`, lets a session in a browser last.
fn web_session(found: &Found, key: &Key, org: &Name) -> Result<time::Duration, ApiError> {
    let read = found.at(key);
    let read = read.and_then(|v| serde_json::from_slice::<Organization>(&v.value).ok());
    let read = read.ok_or_else(|| {
        tracing::error!(%org, "the record of an organization cannot be read: nobody visits it");
        ApiError::SignInUnreadable
    })?;
    Ok(time::Duration::seconds(read.spec.web_session().into()))
}

/// Removes the visits of the people of each of the two organizations at the other that were made before
/// `since`, when what one of them says of the other changed: they let nobody in any more. What is left
/// after a failure is removed by a later visit, or with the organization. Both at once: whoever changed
/// what one says waits [`MADE_WITHIN`] at most.
pub(crate) async fn clear(state: &AppState, one: &Name, other: &Name, since: u64) {
    let of = async |org: &Name, home: &Name| {
        let at = At {
            org,
            uid: Uuid::nil(),
            visits: Some((home, since)),
        };
        let cleared = Stored::new(state, at);
        let cleared = tokio::time::timeout(MADE_WITHIN, cleared.clear(since)).await;
        if !matches!(cleared, Ok(Ok(()))) {
            tracing::warn!(%org, %home, "sessions of another organization's people that are over were \
                not all removed");
        }
    };
    tokio::join!(of(one, other), of(other, one));
}

/// `POST /v1/orgs/{org}/visits`: a session at another organization for the person whose session at this one
/// the request came with. It needs no role.
pub(crate) async fn create_visit(
    Extension(visit): Extension<Visit>,
    asked: Body<Only<CreateVisitRequest>>,
) -> Result<NewSession, ApiError> {
    let Only(asked) = body(asked)?;
    asked.validate_from(&visit.org)?;
    visit.make(asked.organization).await
}
