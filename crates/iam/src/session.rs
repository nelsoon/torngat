//! A signed-in person's session, as the store keeps it: its record, how many an organization has,
//! and where both are. What its holder sends is a [`SessionToken`]. The exchange of the
//! API makes one, and its gate takes one, in the customers' program (#558).
//!
//! A record that is damaged, of another version, or states something that nothing enforces yet is
//! nobody's session: it gives nothing, and stops no other.
//!
//! A switch (#559) is the session that a person of one organization has at another, made of their session
//! at home: the same record, which names that session and has a place of its own. Neither is ever read
//! as the other. The switch of a service ([`Impersonation`]) is made of no session but by a key, and is bound
//! to it.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::external::ExternalId;
use torngat_api::iam::AccountOwner;
use torngat_api::identity::{Groups, TOKEN_AGE_SECONDS};
use torngat_api::session::WEB_CLIENT;
use torngat_api::tenancy::SYSTEM_ORGANIZATION;
use torngat_pki::admin::AdminFingerprint;
use torngat_pki::{Holder, PkiError, SessionId, SessionToken};
use uuid::Uuid;

use crate::bound::{BoundBrowser, BoundKey};
use crate::{
    Account, ActingFor, Format, LOCAL_PROVIDER, Owner, Person, PersonOwner, SUPER_ADMIN_PROVIDER,
    Subject, local_uid,
};

/// Longest session as the server stores it, in bytes: its groups are those of a token, which has at
/// most 16 KiB.
pub const MAX_SESSION_RECORD_LEN: usize = 20 << 10;
/// Longest a person's session can last from when their provider's token was issued: the greatest age
/// that a provider's record can allow its tokens.
pub const MAX_SESSION_LIFE: Duration = Duration::seconds(*TOKEN_AGE_SECONDS.end() as i64);
/// How long a session of an organization's super admin lasts (#557).
pub const SUPER_ADMIN_SESSION_LIFE: Duration = Duration::hours(1);
/// Longest a service of another organization acts as an account by one session.
pub const SERVICE_SESSION_LIFE: Duration = Duration::hours(1);
/// How far a provider's clock can be ahead: as much as when its token was checked.
const TOKEN_LEEWAY: Duration = Duration::seconds(60);

/// Where an organization's session is stored, from the keyspace on:
/// `iam/orgs/<org>/sessions/<2 digits>/<62 digits>/<id>`, the digits being its holder's.
pub fn session_path<'a>(org: &'a Name, session: &'a SessionId) -> (&'static str, [&'a str; 6]) {
    let ((part, rest), id) = (session.holder().parts(), session.id());
    ("iam", ["orgs", org.as_str(), "sessions", part, rest, id])
}

/// [`session_path`] of an operator's session, which belongs to the platform.
pub fn platform_session_path(session: &SessionId) -> (&'static str, [&str; 5]) {
    let ((part, rest), id) = (session.holder().parts(), session.id());
    ("iam", ["platform", "sessions", part, rest, id])
}

/// Where the [`SessionCount`] of an organization is stored.
pub fn session_count_path(org: &Name) -> (&'static str, [&str; 3]) {
    ("iam", ["orgs", org.as_str(), "sessioncount"])
}

/// Where the platform's is.
pub const PLATFORM_SESSION_COUNT_PATH: (&str, [&str; 2]) = ("iam", ["platform", "sessioncount"]);

/// Where a switch is stored: the session at `at` of a person of the organization `home`. Apart from
/// `at`'s own sessions, so that those of one organization can be counted, and found, by themselves:
/// `iam/orgs/<at>/visits/<home>/sessions/<2 digits>/<62 digits>/<id>`.
pub fn switch_path<'a>(
    at: &'a Name,
    home: &'a Name,
    session: &'a SessionId,
) -> (&'static str, [&'a str; 8]) {
    let ((part, rest), id) = (session.holder().parts(), session.id());
    let (at, home) = (at.as_str(), home.as_str());
    (
        "iam",
        ["orgs", at, "visits", home, "sessions", part, rest, id],
    )
}

/// Where the [`SessionCount`] of the switches at `at` of the people of `home` is stored.
pub fn switch_count_path<'a>(at: &'a Name, home: &'a Name) -> (&'static str, [&'a str; 5]) {
    (
        "iam",
        ["orgs", at.as_str(), "visits", home.as_str(), "count"],
    )
}

/// A session that was made or read here, so one that holds together. Its end is set when it is made and
/// nothing moves it. One of a program lets its holder in only while the provider's last token vouches for
/// them too ([`Self::until`]), which a renewal alone moves ([`Self::renewed`]).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSession(Record);

/// A session as stored, at-rest format version 1: JSON with these fields and no other.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: Format,
    secret_sha256: String,
    /// The uid of the organization it is a session at; left out for the platform.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    owner_uid: Option<Uuid>,
    principal: SessionPrincipal,
    #[serde(with = "time::serde::rfc3339")]
    create_time: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    expire_time: OffsetDateTime,
    client: Name,
    // The three that narrow a session or say for whom it acts. A service's switch has the first and the
    // last ([`Record::service`]), and a browser's session at home the first ([`BoundBrowser`]). Else nothing
    // enforces one yet: only `null`, `"none"` and `null` pass.
    bound_key: BoundKey,
    ceiling: Value,
    acting_for: Value,
    /// Of a session that is renewed alone, and always there: the end of the provider's last token, never
    /// after `expire_time`. Its holder is let in before it only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "present_time"
    )]
    vouched_until: Option<OffsetDateTime>,
    /// Of a switch alone, and always there: the id of the session at home that it was made of. Its
    /// holder is the switch's own.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    home_session: Option<String>,
}

/// What a field that is there has: `null` is not the same as left out.
pub(crate) fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// [`present`], of a time.
pub(crate) fn present_time<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<OffsetDateTime>, D::Error> {
    time::serde::rfc3339::deserialize(d).map(Some)
}

impl Record {
    fn owner(&self) -> Owner {
        self.owner_uid.map_or(Owner::Platform, Owner::Organization)
    }
}

/// Whose session it is. Another kind of caller is another `kind`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SessionPrincipal {
    User(SessionUser),
    #[serde(rename = "emergency")]
    SuperAdmin(SessionSuperAdmin),
    ServiceAccount(SessionAccount),
}

/// The account that a service of another organization acts as: one of the organization that it is a session
/// at.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionAccount {
    org: Name,
    account: Name,
    account_uid: Uuid,
}

/// The service, and the reference that its organization had for the account's when the switch was made.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionActingFor {
    organization: Name,
    organization_uid: Uuid,
    account: Name,
    account_uid: Uuid,
    /// The name that its key had, for people alone: `bound_key` says which key it is.
    key: Name,
    reference: ExternalId,
}

/// What the switch of a service says: a service account of one organization, as an account of another. It
/// holds only by the key that it is bound to, and while both organizations still say so: whoever takes one
/// compares the uids and the reference with what is stored then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impersonation {
    /// The account that it acts as, with who it is in [`Account::acting_for`].
    pub account: Account,
    pub reference: ExternalId,
    /// The service's key.
    pub key: AdminFingerprint,
    /// What that key was called when the switch was made. To show and to log, never compared.
    pub key_name: Name,
}

/// The organization's super admin, which no provider vouches for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSuperAdmin {
    org: Name,
    uid: Uuid,
    account: Uuid,
    /// The id of the code that the account had answered at the sign-in. With another one it is no
    /// longer the account that signed in.
    code: String,
    /// The session's id. A person's is in its key; there is one key for every session of the account.
    id: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionUser {
    /// Whose provider vouched for them.
    owner: ProviderOwner,
    provider: Name,
    provider_uid: Uuid,
    provider_generation: u64,
    /// When the provider issued the token it was made from, or last renewed with.
    #[serde(with = "time::serde::rfc3339")]
    token_iat: OffsetDateTime,
    subject: String,
    groups: Groups,
    groups_are_names: bool,
}

impl SessionUser {
    /// Whether who has [`LOCAL_PROVIDER`] in the provider's place has all that a local user of their
    /// organization has, and nobody else has any of it. The platform's own organization has none.
    fn is_local_whole_or_not(&self) -> bool {
        let ProviderOwner::Organization { org, uid } = &self.owner else {
            return true;
        };
        let is_local = self.provider.as_str() == LOCAL_PROVIDER;
        let is_user = || org.as_str() != SYSTEM_ORGANIZATION && local_uid(&self.subject).is_some();
        is_local == (self.provider_uid == *uid) && (!is_local || is_user())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ProviderOwner {
    /// Braces, as serde lets a variant without them take any field.
    Platform {},
    Organization {
        org: Name,
        uid: Uuid,
    },
}

impl ProviderOwner {
    fn name(&self) -> Option<&Name> {
        match self {
            Self::Platform {} => None,
            Self::Organization { org, .. } => Some(org),
        }
    }
}

/// Why a stored session or count cannot be used. For the log: it repeats nothing of what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionDamage {
    #[error("it is longer than {MAX_SESSION_RECORD_LEN} bytes")]
    TooLong,
    #[error("it is of another version, or does not decode")]
    Unreadable,
    #[error("the hash of its secret, a uid, its provider's generation or its person is not one")]
    BadIdentity,
    #[error("it is of another person than its key's")]
    AnotherHolder,
    #[error("it is at another organization than its key's, or not the platform's")]
    AnotherOwner,
    #[error("it ends before it begins, is older than its token, or outlasts any token")]
    BadTimes,
    #[error("it is a service's, and a browser's or without who acts as which account by which key")]
    BadService,
    #[error("its {0} is not enforced yet")]
    NotEnforced(&'static str),
}

/// Why no session was made.
#[derive(Debug, thiserror::Error)]
pub enum NewSessionError {
    #[error("what the person signed in with has ended")]
    Ended,
    #[error("no switch is made of this kind of session")]
    NoVisitor,
    #[error("the session cannot be stored: {0}")]
    Damage(#[from] SessionDamage),
    #[error(transparent)]
    Token(#[from] PkiError),
}

/// Why a session was not renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotRenewed {
    #[error("this kind of session is not renewed")]
    NotOne,
    #[error("the token is of somebody else")]
    AnotherPerson,
    #[error("the session is over, or the provider has other settings than at the sign-in")]
    Ended,
    #[error("the token has ended")]
    TokenEnded,
    #[error("the token is older than the one that the session has")]
    OlderToken,
    #[error("the renewed session cannot be stored: {0}")]
    Damage(#[from] SessionDamage),
}

/// What a session is made from: a person, and what was checked when their provider's token was.
#[derive(Debug, Clone, Copy)]
pub struct SignIn<'a> {
    pub person: &'a Person,
    /// When the provider issued the token.
    pub token_iat: OffsetDateTime,
    /// The `metadata.generation` of the provider's record.
    pub provider_generation: u64,
    /// How long the session lasts, where that is the platform's to say. `None`: as long as what they
    /// signed in with.
    pub lasts: Option<Duration>,
    /// Whether it lets them in only while what they signed in with lasts, and is then renewed with a new
    /// token ([`StoredSession::renewed`]).
    pub renewable: bool,
}

impl StoredSession {
    /// A new session of a person whose provider vouched for them, and its token. It ends when what they
    /// signed in with does ([`Person::until`]), or [`SignIn::lasts`], at most [`MAX_SESSION_LIFE`], after the
    /// token's issue (after `now`, if the provider's clock is ahead); nothing moves that end. So the same
    /// token makes none that ends later, and none at all once that has passed. None is made for who
    /// signed in with what has ended. One that is [`SignIn::renewable`] lets nobody in after the token's
    /// end until it is renewed.
    pub fn make(
        from: &SignIn<'_>,
        client: Name,
        now: OffsetDateTime,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let person = from.person;
        if now >= person.until {
            return Err(NewSessionError::Ended);
        }
        let expire_time = from.lasts.map_or(person.until, |lasts| {
            let since = from.token_iat.min(now);
            since.saturating_add(lasts.min(MAX_SESSION_LIFE))
        });
        if now >= expire_time {
            return Err(NewSessionError::Ended);
        }
        let holder = Holder::person(person.provider_uid, person.subject.as_str());
        let token = SessionToken::generate(holder)?;
        let (at, owner) = match &person.owner {
            PersonOwner::Platform => (Owner::Platform, ProviderOwner::Platform {}),
            PersonOwner::Organization { name, uid } => {
                let org = name.clone();
                let owner = ProviderOwner::Organization { org, uid: *uid };
                (Owner::Organization(*uid), owner)
            }
        };
        let principal = SessionPrincipal::User(SessionUser {
            owner,
            provider: person.provider.clone(),
            provider_uid: person.provider_uid,
            provider_generation: from.provider_generation,
            token_iat: from.token_iat,
            subject: person.subject.as_str().to_owned(),
            groups: person.groups.clone(),
            groups_are_names: person.groups_are_names,
        });
        let vouched_until = from.renewable.then(|| person.until.min(expire_time));
        let times = (now, expire_time, vouched_until);
        Self::new(token, at, principal, times, client)
    }

    /// This session, whose id is `id`, once the provider vouched for its person again with the token that
    /// `from` is of: they are let in until that token's end, by the groups it states. Its secret and
    /// its end stay. Whoever asks must have proved the secret.
    pub fn renewed(
        &self,
        id: &SessionId,
        from: &SignIn<'_>,
        now: OffsetDateTime,
    ) -> Result<Self, NotRenewed> {
        let mut record = self.0.clone();
        let (SessionPrincipal::User(user), Some(_)) = (&mut record.principal, record.vouched_until)
        else {
            return Err(NotRenewed::NotOne);
        };
        let person = from.person;
        if user.provider_uid != person.provider_uid || user.subject != person.subject.as_str() {
            return Err(NotRenewed::AnotherPerson);
        }
        // A token dated past the session's end, by a provider whose clock is ahead, is no more of it.
        if self.is_over(now)
            || from.token_iat >= record.expire_time
            || user.provider_generation != from.provider_generation
        {
            return Err(NotRenewed::Ended);
        }
        if now >= person.until {
            return Err(NotRenewed::TokenEnded);
        }
        // Not the groups of before. The same token again is the same renewal, whose answer was lost.
        if from.token_iat < user.token_iat {
            return Err(NotRenewed::OlderToken);
        }
        user.token_iat = from.token_iat;
        user.groups = person.groups.clone();
        user.groups_are_names = person.groups_are_names;
        record.vouched_until = Some(person.until.min(record.expire_time));
        let owner = record.owner();
        Ok(Self::checked(record, owner, id)?)
    }

    /// This new session of a browser, whose id is `id`, with an offer to bind it: `sha256` is the offer's
    /// hash, in hex. Whoever answers it before `until` binds it ([`Self::registered`]).
    pub fn offered(
        &self,
        id: &SessionId,
        sha256: &str,
        until: OffsetDateTime,
    ) -> Result<Self, SessionDamage> {
        self.bound_to(id, BoundBrowser::offered(sha256, until))
    }

    /// This session once its browser answered the offer with `key`. `pass_secret` is a new random one.
    /// `None`: it has a key, or no offer.
    pub fn registered(
        &self,
        id: &SessionId,
        key: &[u8; 64],
        pass_secret: &[u8; 32],
    ) -> Option<Self> {
        let browser = self.browser()?.registered(key, pass_secret)?;
        self.bound_to(id, browser).ok()
    }

    /// This session once a pass was shown with it: from `now` on its cookie needs one. `None`: no key is
    /// registered, or it is bound already.
    pub fn bound(&self, id: &SessionId, now: OffsetDateTime) -> Option<Self> {
        let browser = self.browser()?.bound(now)?;
        self.bound_to(id, browser).ok()
    }

    fn bound_to(&self, id: &SessionId, browser: BoundBrowser) -> Result<Self, SessionDamage> {
        let mut record = self.0.clone();
        record.bound_key = BoundKey::Browser(Box::new(browser));
        let owner = record.owner();
        Self::checked(record, owner, id)
    }

    /// The browser that it was offered to be bound to, or is.
    pub fn browser(&self) -> Option<&BoundBrowser> {
        match &self.0.bound_key {
            BoundKey::Browser(browser) => Some(browser),
            BoundKey::Nothing | BoundKey::Other(_) => None,
        }
    }

    /// A new session of the super admin `account` of the organization `org`, whose uid is `uid`,
    /// and its token. `code` is the id of the code that the account has answered.
    pub fn make_super_admin(
        org: &Name,
        uid: Uuid,
        account: Uuid,
        code: &str,
        client: Name,
        now: OffsetDateTime,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let token = SessionToken::generate(Holder::super_admin(org))?;
        let principal = SessionPrincipal::SuperAdmin(SessionSuperAdmin {
            org: org.clone(),
            uid,
            account,
            code: code.to_owned(),
            id: token.id().id().to_owned(),
        });
        let times = (now, now.saturating_add(SUPER_ADMIN_SESSION_LIFE), None);
        Self::new(token, Owner::Organization(uid), principal, times, client)
    }

    /// A switch: a session of this one's person at another organization, whose uid is `at`, and its token.
    /// `id` is this session's own. It never outlasts this one as it is now ([`Self::until`]), nor `lasts`:
    /// a renewal of this one does not move its end, and its groups are those of now. A switch makes none,
    /// nor does the super admin's session or an operator's.
    pub fn visit(
        &self,
        id: &SessionId,
        at: Uuid,
        lasts: Option<Duration>,
        now: OffsetDateTime,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let home = &self.0;
        let is_guest = matches!(&home.principal, SessionPrincipal::User(_))
            && home.home_session.is_none()
            && home.owner_uid.is_some_and(|uid| uid != at);
        if !is_guest {
            return Err(NewSessionError::NoVisitor);
        }
        if self.ended(now) {
            return Err(NewSessionError::Ended);
        }
        let end = lasts.map_or(self.until(), |lasts| {
            now.saturating_add(lasts).min(self.until())
        });
        let token = SessionToken::generate(id.holder().clone())?;
        let record = Record {
            secret_sha256: token.secret_sha256(),
            owner_uid: Some(at),
            create_time: now,
            expire_time: end,
            // The one at home is bound to its browser: this one is its cookie alone.
            bound_key: BoundKey::Nothing,
            vouched_until: None,
            home_session: Some(id.id().to_owned()),
            ..home.clone()
        };
        let switch = Self::checked(record, Owner::Organization(at), token.id())?;
        Ok((token, switch))
    }

    /// The switch of a service at the organization of the account that it acts as, and its token. It lasts
    /// [`SERVICE_SESSION_LIFE`], and never longer than the key, which ends at `key_ends`. None is made for
    /// an account of a project or of the platform, or one as which no service of another organization acts,
    /// nor for a browser ([`WEB_CLIENT`]).
    pub fn make_service(
        of: &Impersonation,
        key_ends: OffsetDateTime,
        client: Name,
        now: OffsetDateTime,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let account = &of.account;
        let (AccountOwner::Organization { org }, Some(at), Some(by)) =
            (&account.owner, account.owner_uid, &account.acting_for)
        else {
            return Err(NewSessionError::NoVisitor);
        };
        if now >= key_ends {
            return Err(NewSessionError::Ended);
        }
        let token = SessionToken::generate(Holder::service(by.account_uid, account.uid))?;
        let acting_for = SessionActingFor {
            organization: by.organization.clone(),
            organization_uid: by.organization_uid,
            account: by.account.clone(),
            account_uid: by.account_uid,
            key: of.key_name.clone(),
            reference: of.reference.clone(),
        };
        let record = Record {
            v: Format,
            secret_sha256: token.secret_sha256(),
            owner_uid: Some(at),
            principal: SessionPrincipal::ServiceAccount(SessionAccount {
                org: org.clone(),
                account: account.name.clone(),
                account_uid: account.uid,
            }),
            create_time: now,
            expire_time: now.saturating_add(SERVICE_SESSION_LIFE).min(key_ends),
            client,
            bound_key: BoundKey::Other(of.key.to_string().into()),
            ceiling: "none".into(),
            acting_for: serde_json::to_value(acting_for).map_err(|_| SessionDamage::BadService)?,
            vouched_until: None,
            home_session: None,
        };
        let switch = Self::checked(record, Owner::Organization(at), token.id())?;
        Ok((token, switch))
    }

    fn new(
        token: SessionToken,
        at: Owner,
        principal: SessionPrincipal,
        (create_time, expire_time, vouched_until): (
            OffsetDateTime,
            OffsetDateTime,
            Option<OffsetDateTime>,
        ),
        client: Name,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let record = Record {
            v: Format,
            secret_sha256: token.secret_sha256(),
            owner_uid: match at {
                Owner::Platform => None,
                Owner::Organization(uid) => Some(uid),
            },
            principal,
            create_time,
            expire_time,
            client,
            bound_key: BoundKey::Nothing,
            ceiling: "none".into(),
            acting_for: Value::Null,
            vouched_until,
            home_session: None,
        };
        let session = Self::checked(record, at, token.id())?;
        Ok((token, session))
    }

    /// The session stored under `id` of `owner`: the organization there is now, by its uid, or the
    /// platform. Never a switch.
    pub fn decode(owner: Owner, id: &SessionId, value: &[u8]) -> Result<Self, SessionDamage> {
        let session = Self::checked(read(value)?, owner, id)?;
        let is_switch = session.0.home_session.is_some() || session.0.is_service();
        (!is_switch)
            .then_some(session)
            .ok_or(SessionDamage::AnotherOwner)
    }

    /// The switch stored under `id` at the organization there is now with the uid `at`, below the name
    /// `home`: of a person or a service of an organization of that name, and nothing else.
    pub fn decode_switch(
        at: Uuid,
        home: &Name,
        id: &SessionId,
        value: &[u8],
    ) -> Result<Self, SessionDamage> {
        let switch = Self::checked(read(value)?, Owner::Organization(at), id)?;
        let is_theirs = match &switch.0.principal {
            SessionPrincipal::User(user) => {
                switch.home().is_some() && user.owner.name() == Some(home)
            }
            SessionPrincipal::ServiceAccount(_) => {
                let by = switch.service().and_then(|s| s.account.acting_for);
                by.is_some_and(|by| by.organization == *home)
            }
            SessionPrincipal::SuperAdmin(_) => false,
        };
        is_theirs
            .then_some(switch)
            .ok_or(SessionDamage::AnotherOwner)
    }

    /// As stored; `None` when that would be longer than a session is read.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let value = serde_json::to_vec(&self.0)?;
        Ok((value.len() <= MAX_SESSION_RECORD_LEN).then_some(value))
    }

    /// The one way to have a session.
    fn checked(record: Record, owner: Owner, id: &SessionId) -> Result<Self, SessionDamage> {
        let is_service = record.is_service();
        for (field, unused) in [
            ("bound_key", is_service || record.is_bound_as_it_may()),
            ("ceiling", record.ceiling == "none"),
            ("acting_for", is_service || record.acting_for.is_null()),
        ] {
            if !unused {
                return Err(SessionDamage::NotEnforced(field));
            }
        }
        if record.owner() != owner {
            return Err(SessionDamage::AnotherOwner);
        }
        let (home, holder) = match &record.principal {
            SessionPrincipal::User(user) => {
                let home = match user.owner {
                    ProviderOwner::Platform {} => Owner::Platform,
                    ProviderOwner::Organization { uid, .. } => Owner::Organization(uid),
                };
                (home, Holder::person(user.provider_uid, &user.subject))
            }
            SessionPrincipal::SuperAdmin(of) => {
                (Owner::Organization(of.uid), Holder::super_admin(&of.org))
            }
            SessionPrincipal::ServiceAccount(of) => {
                let by = record.service().and_then(|s| s.account.acting_for);
                let by = by.ok_or(SessionDamage::BadService)?;
                let holder = Holder::service(by.account_uid, of.account_uid);
                (Owner::Organization(by.organization_uid), holder)
            }
        };
        // A person of one organization with a session at another: a switch, which says so.
        match &record.home_session {
            None if owner != home && !is_service => {
                return Err(SessionDamage::NotEnforced("principal's owner"));
            }
            None => {}
            Some(session) => {
                let is_switch = owner != home
                    && ![owner, home].contains(&Owner::Platform)
                    && matches!(record.principal, SessionPrincipal::User(_))
                    && torngat_pki::unhex::<16>(session).is_some();
                if !is_switch {
                    return Err(SessionDamage::BadIdentity);
                }
            }
        }
        let is_one = match &record.principal {
            SessionPrincipal::User(user) => {
                !user.provider_uid.is_nil()
                    && user.provider_generation != 0
                    && Subject::new(&user.subject).is_ok()
                    && user.is_local_whole_or_not()
            }
            SessionPrincipal::SuperAdmin(of) => {
                !of.account.is_nil() && torngat_pki::unhex::<8>(&of.code).is_some()
            }
            // [`Record::service`] looked.
            SessionPrincipal::ServiceAccount(_) => true,
        };
        if torngat_pki::unhex::<32>(&record.secret_sha256).is_none()
            || home == Owner::Organization(Uuid::nil())
            || !is_one
        {
            return Err(SessionDamage::BadIdentity);
        }
        let is_another =
            matches!(&record.principal, SessionPrincipal::SuperAdmin(of) if of.id != id.id());
        if holder != *id.holder() || is_another {
            return Err(SessionDamage::AnotherHolder);
        }
        let (create, expire) = (record.create_time, record.expire_time);
        let outlasts = match (&record.principal, record.vouched_until) {
            (SessionPrincipal::User(user), None) => {
                user.token_iat > create.saturating_add(TOKEN_LEEWAY)
                    || expire > user.token_iat.saturating_add(MAX_SESSION_LIFE)
            }
            // Renewed: its token can be newer than the sign-in, and the end counts from the sign-in.
            (SessionPrincipal::User(user), Some(vouched)) => {
                record.home_session.is_some()
                    || expire > create.saturating_add(MAX_SESSION_LIFE)
                    || !(create < vouched && vouched <= expire)
                    || !(user.token_iat < vouched
                        && vouched <= user.token_iat.saturating_add(MAX_SESSION_LIFE))
            }
            (SessionPrincipal::SuperAdmin(_), vouched) => {
                vouched.is_some() || expire > create.saturating_add(SUPER_ADMIN_SESSION_LIFE)
            }
            // Not renewed: its service makes another with its key.
            (SessionPrincipal::ServiceAccount(_), vouched) => {
                vouched.is_some() || expire > create.saturating_add(SERVICE_SESSION_LIFE)
            }
        };
        if expire <= create || outlasts {
            return Err(SessionDamage::BadTimes);
        }
        Ok(Self(record))
    }

    /// Of the switch of a service, what it says; `None` for any other session.
    pub fn service(&self) -> Option<Impersonation> {
        self.0.service()
    }

    /// Of a person's switch, the session at home that it was made of: it holds only while that one does.
    pub fn home(&self) -> Option<SessionId> {
        let (SessionPrincipal::User(user), Some(id)) = (&self.0.principal, &self.0.home_session)
        else {
            return None;
        };
        let holder = Holder::person(user.provider_uid, &user.subject);
        holder.session(id).ok()
    }

    /// What [`SessionToken::proves`] compares with.
    pub fn secret_sha256(&self) -> &str {
        &self.0.secret_sha256
    }

    /// Until when it lets its holder in, unless it is renewed: its end, or that of the provider's token.
    pub fn until(&self) -> OffsetDateTime {
        self.0.vouched_until.unwrap_or(self.0.expire_time)
    }

    /// Whether it lets nobody in at `now`, with no leeway. One that is renewed may again:
    /// [`Self::is_over`].
    pub fn ended(&self, now: OffsetDateTime) -> bool {
        now >= self.until()
    }

    /// Whether it lets nobody in from `now` on, whatever happens: it can be removed.
    pub fn is_over(&self, now: OffsetDateTime) -> bool {
        now >= self.0.expire_time
    }

    /// Until when it can be renewed: its end. `None`: it is not.
    pub fn renewable_until(&self) -> Option<OffsetDateTime> {
        self.0.vouched_until.map(|_| self.0.expire_time)
    }

    /// The person it makes a caller, for as long as it lets them in ([`Self::until`]). `None` for a service
    /// ([`Self::service`]); and for a subject that is none, which [`Self::checked`] lets no session have.
    pub fn person(&self) -> Option<Person> {
        let user = match &self.0.principal {
            SessionPrincipal::User(user) => user,
            SessionPrincipal::ServiceAccount(_) => return None,
            SessionPrincipal::SuperAdmin(of) => {
                return Some(Person {
                    owner: PersonOwner::Organization {
                        name: of.org.clone(),
                        uid: of.uid,
                    },
                    provider: Name::new(SUPER_ADMIN_PROVIDER).ok()?,
                    provider_uid: of.account,
                    subject: Subject::new("account").ok()?,
                    groups: Groups::Stated(Vec::new()),
                    groups_are_names: false,
                    until: self.0.expire_time,
                    super_admin: true,
                });
            }
        };
        Some(Person {
            owner: match &user.owner {
                ProviderOwner::Platform {} => PersonOwner::Platform,
                ProviderOwner::Organization { org, uid } => PersonOwner::Organization {
                    name: org.clone(),
                    uid: *uid,
                },
            },
            provider: user.provider.clone(),
            provider_uid: user.provider_uid,
            subject: Subject::new(&user.subject).ok()?,
            groups: user.groups.clone(),
            groups_are_names: user.groups_are_names,
            until: self.until(),
            super_admin: false,
        })
    }

    /// The generation that the provider's record had. With another one the provider's settings are
    /// no longer those that the person signed in under. 0, which no record has, for the super
    /// admin and for a service: who does not ask for [`Self::answered_code`] or [`Self::service`] finds that
    /// nothing vouches for it.
    pub fn provider_generation(&self) -> u64 {
        match &self.0.principal {
            SessionPrincipal::User(user) => user.provider_generation,
            SessionPrincipal::SuperAdmin(_) | SessionPrincipal::ServiceAccount(_) => 0,
        }
    }

    /// Of the super admin's session, the id of the code that the account had answered at the
    /// sign-in: the session holds only while that is the one it has answered.
    pub fn answered_code(&self) -> Option<&str> {
        match &self.0.principal {
            SessionPrincipal::User(_) | SessionPrincipal::ServiceAccount(_) => None,
            SessionPrincipal::SuperAdmin(of) => Some(&of.code),
        }
    }

    /// When they signed in: a person, when their last token was issued.
    pub fn token_iat(&self) -> OffsetDateTime {
        match &self.0.principal {
            SessionPrincipal::User(user) => user.token_iat,
            SessionPrincipal::SuperAdmin(_) | SessionPrincipal::ServiceAccount(_) => {
                self.0.create_time
            }
        }
    }

    pub fn create_time(&self) -> OffsetDateTime {
        self.0.create_time
    }

    pub fn expire_time(&self) -> OffsetDateTime {
        self.0.expire_time
    }

    pub fn client(&self) -> &Name {
        &self.0.client
    }
}

impl Record {
    fn is_service(&self) -> bool {
        matches!(self.principal, SessionPrincipal::ServiceAccount(_))
    }

    /// Not of a service: a browser's session at an organization may be bound to it, a person's, a guest's or
    /// the super admin's, any other to nothing.
    fn is_bound_as_it_may(&self) -> bool {
        let may_be = self.owner_uid.is_some()
            && self.vouched_until.is_none()
            && self.client.as_str() == WEB_CLIENT;
        match &self.bound_key {
            BoundKey::Nothing => true,
            key => may_be && key.is_a_browser_s(),
        }
    }

    /// Of a service, all that it says of who acts as which account and by which key. `None`: it is not a
    /// service's, or does not say that whole, or the two are of one organization, or it is a browser's: a
    /// cookie carries no service.
    fn service(&self) -> Option<Impersonation> {
        let SessionPrincipal::ServiceAccount(of) = &self.principal else {
            return None;
        };
        let by: SessionActingFor = serde_json::from_value(self.acting_for.clone()).ok()?;
        // serde would read an array too, as the fields in their order.
        if serde_json::to_value(&by).ok()? != self.acting_for {
            return None;
        }
        let at = self.owner_uid?;
        let are_two = at != by.organization_uid && of.org != by.organization;
        let uids = [at, of.account_uid, by.organization_uid, by.account_uid];
        let is_web = self.client.as_str() == WEB_CLIENT;
        if !are_two || is_web || uids.iter().any(Uuid::is_nil) {
            return None;
        }
        Some(Impersonation {
            account: Account {
                owner: AccountOwner::Organization {
                    org: of.org.clone(),
                },
                owner_uid: Some(at),
                name: of.account.clone(),
                uid: of.account_uid,
                acting_for: Some(ActingFor {
                    organization: by.organization,
                    organization_uid: by.organization_uid,
                    account: by.account,
                    account_uid: by.account_uid,
                }),
            },
            reference: by.reference,
            key: AdminFingerprint::parse(self.bound_key.text()?).ok()?,
            key_name: by.key,
        })
    }
}

/// Neither the hash nor who it is.
impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession")
            .field("client", &self.0.client)
            .field("expire_time", &self.0.expire_time)
            .finish_non_exhaustive()
    }
}

fn read<'a, T: Deserialize<'a>>(value: &'a [u8]) -> Result<T, SessionDamage> {
    if value.len() > MAX_SESSION_RECORD_LEN {
        return Err(SessionDamage::TooLong);
    }
    // serde would read an array too, as the fields in their order.
    if !value.starts_with(b"{") {
        return Err(SessionDamage::Unreadable);
    }
    serde_json::from_slice(value).map_err(|_| SessionDamage::Unreadable)
}

/// How many sessions an organization has in the store, those that ended and are not yet removed too.
/// How many it may have is not this type's to say: a count above a limit is still the count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCount(pub u32);

/// A count as stored: at-rest format version 1.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CountRecord {
    v: Format,
    sessions: u32,
}

impl SessionCount {
    /// One that is damaged is never read as none.
    pub fn decode(value: &[u8]) -> Result<Self, SessionDamage> {
        read(value).map(|CountRecord { sessions, .. }| Self(sessions))
    }

    pub fn encode(self) -> Result<Vec<u8>, serde_json::Error> {
        let (v, sessions) = (Format, self.0);
        serde_json::to_vec(&CountRecord { v, sessions })
    }
}
