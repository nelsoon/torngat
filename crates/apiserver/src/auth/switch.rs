//! A switch (`POST /v1/orgs/{org}/sessions:switch`, #559): a session that a person of one organization has at
//! another, for the session that they have at their own, which is the one in the path.
//!
//! Both organizations must have agreed to it ([`crate::external`]), and then it gives nothing by itself: a
//! role there does. It never outlasts the session at home, and holds only while that one does, the
//! person's provider is as it was and the agreement stands: each decision about them reads all of it
//! again ([`crate::load::switched`]).
//!
//! A service account impersonates (`POST /v1/orgs/{org}/sessions:impersonate`): it asks with its key, to act as an account of the other organization that
//! trusts it, by the reference that its own organization has for that one ([`crate::trusts`]). It lasts
//! an hour and is bound to the key: the gate takes it only on a connection that proved it. Each decision
//! reads again what both organizations say of the two accounts, and the key's record. It has the roles
//! of the account that it acts as, and [`MAX_SESSIONS_OF_SERVICE`](super::exchange::MAX_SESSIONS_OF_SERVICE)
//! sessions with one key as that one.
//!
//! It asks no permission. What it writes is on the condition that all it was judged by is as it was read:
//! the two states, the session at home or the key's record and what is said of the two accounts, and what
//! each organization says of the other. It writes in another organization than its path's, and so do the
//! two requests that change what one says of the other ([`clear`]): there nothing but switches and the count
//! of them. Each other organization has [`MAX_SWITCHES`] places at the one switched to, apart from the places of
//! that one's own people and of every other's.
//!
//! Whoever may not switch is told so in one way, whatever the reason: that the other organization is not
//! there, is being deleted or does not agree is not said, nor what is wrong with what is stored of it,
//! unless their own agrees. All is in one read of the same keys, so no answer is faster than another; of a
//! service that read names the holder of its sessions, so the account that it asks for is read before,
//! whatever comes of it. A guest and the super admin, who switch nobody from here, are told so before
//! their body is read or any place is taken: the places are those of the sign-ins of the organization that
//! is called.

use axum::extract::Extension;
use torngat_accounts::browser::Offer;
use torngat_api::external::ExternalId;
use torngat_api::session::{ImpersonateRequest, SwitchSessionRequest};
use torngat_api::tenancy::State as Life;
use torngat_iam::{
    Account, AccountRecord, ActingFor, Impersonation, NewSessionError, StoredSession,
};
use torngat_pki::{Holder, SwitchToken};
use torngat_store::Key;

use super::exchange::{At, MADE_WITHIN, NewSession, Stored, TRIES, Taken, organization, told_once};
use super::proof::Again;
use super::session::{Open, acting, is_web};
use super::*;
use crate::crud::{invalid, retry_wait};
use crate::external::{agreed_since, both};
use crate::handlers::{body, now};
use crate::merge::Only;
use crate::service_accounts::{account_key, fingerprint_at};
use crate::tenancy::{Body, record_key};
use crate::trusts::{says_so, says_so_at};

/// The `client` of a service account's switch.
const SERVICE_CLIENT: &str = "service-account";

/// Switches of the people and the service accounts of one organization at another, those that ended and are
/// not yet removed too. There are at most [`torngat_api::external::MAX_INBOUND`] times as many at one
/// organization.
pub const MAX_SWITCHES: u32 = 256;

/// Somebody let in at their own organization, a person by their session or a service account by its key, to
/// be given one at another.
#[derive(Debug, Clone)]
pub(crate) struct Switch {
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
    /// The caller's address, as the connection has it.
    address: Option<IpAddr>,
    /// Held until the request is over.
    _arriving: Arc<Taken>,
}

/// What is asked: a switch, or with `service` an impersonation.
#[derive(Debug)]
pub(crate) struct Asked {
    organization: Name,
    /// The account there to act as, and the external ID that one's own organization has for that one.
    service: Option<(Name, ExternalId)>,
}

/// What a switch is made of, and its record.
#[derive(Debug, Clone)]
enum AtHome {
    /// A person's own session at their organization.
    Person(Arc<Open>, Stamp),
    /// A service account's own key.
    Service(Box<ByKey>, Stamp),
}

#[derive(Debug, Clone)]
struct ByKey {
    account: Account,
    key: AdminFingerprint,
    name: Name,
    ends: time::OffsetDateTime,
}

impl AtHome {
    /// `None`: they are a guest here, or the super admin.
    fn of(caller: &Caller) -> Option<Self> {
        let record = caller.checked.clone()?;
        match (&caller.principal, &caller.session) {
            (Principal::User(_), Some(open)) => {
                let is_own = open.guest.is_none() && open.stored.answered_code().is_none();
                is_own.then(|| Self::Person(open.clone(), record))
            }
            (Principal::ServiceAccount { account, key: name }, None) => {
                let by = ByKey {
                    account: account.clone(),
                    key: fingerprint_at(&record.key)?,
                    name: name.clone(),
                    ends: caller.key_ends?,
                };
                Some(Self::Service(Box::new(by), record))
            }
            _ => None,
        }
    }

    fn record(&self) -> &Stamp {
        match self {
            Self::Person(_, record) | Self::Service(_, record) => record,
        }
    }
}

/// What one try is to make, by who asks.
enum Making<'a> {
    Person {
        open: &'a Open,
        /// Of a session in a browser, the record that says how long one lasts there.
        says_how_long: Option<Key>,
    },
    Service {
        switch: Box<Impersonation>,
        ends: time::OffsetDateTime,
        /// Where the two organizations say what they do of the two accounts.
        said_at: [Key; 2],
    },
}

impl Switch {
    /// Of the caller of `decided`, who belongs where `on` is or is a guest there: refused, then, before
    /// they take a place of its own people.
    pub(super) fn new(
        gate: &Gate,
        again: Again,
        on: On,
        decided: Decided,
        (source, address): (Option<Source>, Option<IpAddr>),
    ) -> Result<Self, ApiError> {
        let tokens = gate.tokens.as_ref().ok_or(ApiError::Unauthenticated)?;
        let Decided { caller, nodes, .. } = decided;
        let home = nodes.into_iter().next().ok_or(ApiError::Unauthenticated)?;
        let Some(org) = home.of.org() else {
            return Err(ApiError::Unauthenticated);
        };
        let at_home = AtHome::of(&caller).ok_or_else(|| {
            tracing::info!(by = %caller.principal.name(), %org, ?source,
                "a session at another organization was refused: they are not from this one");
            no_switch(gate, &caller.principal)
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
            address,
            _arriving: arriving,
        })
    }

    async fn make(mut self, asked: Asked) -> Result<NewSession, ApiError> {
        let tokens = self.gate.tokens.as_ref();
        let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
        let _place = tokens.exchanges().made.take(&self.org)?;
        // Boxed, as the exchange's.
        let made = tokio::time::timeout(MADE_WITHIN, Box::pin(self.tries(&asked)));
        made.await.unwrap_or(Err(ApiError::SignInBusy))
    }

    async fn tries(&mut self, asked: &Asked) -> Result<NewSession, ApiError> {
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            if let Some((token, switch, offer)) = self.once(asked).await? {
                let to = &asked.organization;
                let id = token.session.id().id();
                // Who they are there: a service account is another one.
                let there = switch.service().map(acting);
                let there = there.unwrap_or_else(|| self.caller.principal.clone());
                let (account_uid, acting_uid, key) = account_of(&there);
                tracing::info!(by = %there.name(), account_uid, acting_uid, key, home = %token.home,
                    org = %to, session = id, client = %switch.client(), source = ?self.source,
                    "a session at another organization was made");
                return told_once(there, to, (id, token.encode()), &switch, offer);
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// What to make for who asks, and whose it is to be.
    async fn making(&self, asked: &Asked) -> Result<(Making<'_>, Holder), ApiError> {
        let to = &asked.organization;
        let (by, name, reference) = match (&self.at_home, &asked.service) {
            (AtHome::Person(open, _), None) => {
                let record = is_web(&open.stored).then(|| record_key(&organization(to)));
                let making = Making::Person {
                    open,
                    says_how_long: record.transpose()?,
                };
                return Ok((making, open.id.holder().clone()));
            }
            (AtHome::Service(by, _), Some((name, reference))) => (by, name, reference),
            (AtHome::Person(..), Some(_)) => {
                return Err(invalid(
                    "sessions:impersonate is for a service account: a person uses sessions:switch",
                ));
            }
            (AtHome::Service(..), None) => {
                return Err(invalid(
                    "a service account uses sessions:impersonate, with the account there and the \
                     external ID for that organization",
                ));
            }
        };
        self.making_service(to, by, name, reference).await
    }

    async fn making_service(
        &self,
        to: &Name,
        by: &ByKey,
        name: &Name,
        reference: &ExternalId,
    ) -> Result<(Making<'_>, Holder), ApiError> {
        let owner = AccountOwner::Organization { org: to.clone() };
        let found = self.gate.state.seam.get(&account_key(to, name)?).await?;
        let found = found.and_then(|v| AccountRecord::decode(&owner, name.as_str(), &v.value));
        // One that is not there is as one that does not trust: what is read next says neither.
        let (uid, owner_uid) = found.map_or((Uuid::nil(), Uuid::nil()), |a| (a.uid, a.owner_uid));
        let home_uid = by.account.owner_uid.ok_or(ApiError::Unauthenticated)?;
        let switch = Impersonation {
            account: Account {
                owner,
                owner_uid: Some(owner_uid),
                name: name.clone(),
                uid,
                acting_for: Some(ActingFor {
                    organization: self.org.clone(),
                    organization_uid: home_uid,
                    account: by.account.name.clone(),
                    account_uid: by.account.uid,
                }),
            },
            reference: reference.clone(),
            key: by.key,
            key_name: by.name.clone(),
        };
        let making = Making::Service {
            said_at: says_so_at(&switch)?,
            switch: Box::new(switch),
            ends: by.ends,
        };
        Ok((making, Holder::service(by.account.uid, uid)))
    }

    /// One try. `None`: something it rests on changed, or the switches had to be counted; the caller is
    /// then who they are now.
    async fn once(
        &mut self,
        asked: &Asked,
    ) -> Result<Option<(SwitchToken, StoredSession, Option<Offer>)>, ApiError> {
        let to = &asked.organization;
        let (making, holder) = self.making(asked).await?;
        let record = self.at_home.record();
        let agreed = both(to, &self.org)?;
        let mut rests = vec![self.home.key.clone(), record.key.clone()];
        rests.extend(agreed.iter().cloned());
        match &making {
            Making::Person { says_how_long, .. } => rests.extend(says_how_long.iter().cloned()),
            Making::Service { said_at, .. } => rests.extend(said_at.iter().cloned()),
        }
        let state = &self.gate.state;
        let unknown = At {
            org: to,
            uid: Uuid::nil(),
            switches: Some((&self.org, 0)),
        };
        let own = vec![unknown.of_person(&holder)?];
        let (found, own) = Stored::new(state, unknown).read(rests, own).await?;
        if !found.has(&self.home) || !found.has(record) {
            self.look_again().await?;
            return Ok(None);
        }

        let [inbound_access, outbound_access] = agreed.each_ref().map(|key| found.at(key));
        let Some(since) = agreed_since((to, inbound_access), (&self.org, outbound_access)) else {
            return Err(self.refused(to));
        };
        let there = found.state_of(to).map_err(|_| {
            tracing::error!(org = %to, "the state of an organization cannot be read: nobody switches to it");
            ApiError::SignInUnreadable
        })?;
        let Some(there) = there.filter(|s| s.state == Life::Active) else {
            return Err(self.refused(to));
        };
        if let Making::Service {
            switch, said_at, ..
        } = &making
        {
            let [allowed, account] = said_at.each_ref().map(|key| found.at(key));
            let account = says_so(switch, allowed, account);
            let account = account.filter(|a| a.owner_uid == there.uid);
            let Some(account) = account else {
                return Err(self.refused(to));
            };
            // Those of its own account were asked with its key.
            if !is_from(self.address, [account.usable_from.as_ref()]) {
                tracing::info!(org = %to, acts_as = %account.uid, address = ?self.address,
                    "a service account asked for a session from an address that the account it would act \
                     as does not work from");
                return Err(self.refused(to));
            }
        }
        let at = At {
            org: to,
            uid: there.uid,
            switches: Some((&self.org, since)),
        };
        let stored = Stored::new(state, at);
        let Some(count) = found.sessions() else {
            stored.count_again(&found).await?;
            return Ok(None);
        };

        let now = now();
        let (made, ended) = match &making {
            Making::Person {
                open,
                says_how_long,
            } => {
                let web = says_how_long.is_some();
                let lasts = says_how_long.as_ref();
                let lasts = lasts.map(|key| found.session_length(key, (to, there.uid), web));
                let made = open
                    .stored
                    .visit(&open.id, there.uid, lasts.transpose()?, now);
                (made, ApiError::SessionEnded)
            }
            Making::Service { switch, ends, .. } => {
                let client = name("client", SERVICE_CLIENT)?;
                let made = StoredSession::make_service(switch, *ends, client, now);
                (made, ApiError::KeyExpired)
            }
        };
        let (token, switch) = made.map_err(|e| match e {
            NewSessionError::Ended => ended,
            NewSessionError::NoVisitor => self.refused(to),
            e => ApiError::Internal(e.to_string()),
        })?;
        let (switch, offer) = browser::offered(switch, token.id())?;
        let new = (&token, &switch);
        let room = stored.room(&found, count, own, new, now).await?;
        let Some(room) = room else { return Ok(None) };
        let full = room.is_past(MAX_SWITCHES);
        let made = stored.add(&found, room, full, new, now).await?;
        let home = self.org.clone();
        let session = token;
        Ok(made.then(|| (SwitchToken { home, session }, switch, offer)))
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
        let (account_uid, _, key) = account_of(by);
        tracing::info!(by = %by.name(), account_uid, key, org = %to, source = ?self.source,
            "a session at another organization was refused");
        no_switch(&self.gate, by)
    }
}

/// The one refusal of a person, and the one of a service account.
fn no_switch(gate: &Gate, by: &Principal) -> ApiError {
    gate.state.places.denied(by);
    match by {
        Principal::ServiceAccount { .. } => ApiError::NoImpersonation,
        Principal::User(_) | Principal::AdminKey { .. } | Principal::Support { .. } => {
            ApiError::NoSwitch
        }
    }
}

/// Removes the switches of the people of each of the two organizations at the other that were made before
/// `since`, when what one of them says of the other changed: they let nobody in any more. What is left
/// after a failure is removed by a later switch, or with the organization. Both at once: whoever changed
/// what one says waits [`MADE_WITHIN`] at most.
pub(crate) async fn clear(state: &AppState, one: &Name, other: &Name, since: u64) {
    let of = async |org: &Name, home: &Name| {
        let at = At {
            org,
            uid: Uuid::nil(),
            switches: Some((home, since)),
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

/// `POST /v1/orgs/{org}/sessions:switch`: a session at another organization for the person whose session at
/// this one the request came with. It needs no role.
pub(crate) async fn create_switch(
    Extension(switch): Extension<Switch>,
    asked: Body<Only<SwitchSessionRequest>>,
) -> Result<NewSession, ApiError> {
    let Only(asked) = body(asked)?;
    asked.validate_from(&switch.org)?;
    let organization = asked.organization;
    let asked = Asked {
        organization,
        service: None,
    };
    switch.make(asked).await
}

/// `POST /v1/orgs/{org}/sessions:impersonate`: a session as an account of another organization for the
/// service account of this one whose key the request came with. It needs no role.
pub(crate) async fn create_impersonation(
    Extension(switch): Extension<Switch>,
    asked: Body<Only<ImpersonateRequest>>,
) -> Result<NewSession, ApiError> {
    let Only(asked) = body(asked)?;
    asked.validate_from(&switch.org)?;
    let service = Some((asked.service_account, asked.external_id));
    let organization = asked.organization;
    let asked = Asked {
        organization,
        service,
    };
    switch.make(asked).await
}
