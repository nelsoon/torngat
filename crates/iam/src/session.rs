//! A signed-in person's session, as the store keeps it: its record, how many an organization has,
//! and where both are. What its holder sends is a [`SessionToken`]. The exchange of the
//! API makes one, and its gate takes one, in the customers' program (#558).
//!
//! A record that is damaged, of another version, or states something that nothing enforces yet is
//! nobody's session: it gives nothing, and stops no other.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::identity::{Groups, TOKEN_AGE_SECONDS};
use torngat_pki::{Holder, PkiError, SessionId, SessionToken};
use uuid::Uuid;

use crate::{EMERGENCY_PROVIDER, Format, Owner, Person, PersonOwner, Subject};

/// Longest session as the server stores it, in bytes: its groups are those of a token, which has at
/// most 16 KiB.
pub const MAX_SESSION_RECORD_LEN: usize = 20 << 10;
/// Longest a person's session can last from when their provider's token was issued: the greatest age
/// that a provider's record can allow its tokens.
pub const MAX_SESSION_LIFE: Duration = Duration::seconds(*TOKEN_AGE_SECONDS.end() as i64);
/// How long a session of an organization's emergency account lasts (#557).
pub const EMERGENCY_SESSION_LIFE: Duration = Duration::hours(1);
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

/// A session that was made or read here, so one that holds together. Nothing changes one: its
/// end is set when it is made.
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
    // The three that narrow a session or say for whom it acts. Nothing enforces one yet, so only
    // `null`, `"none"` and `null` pass.
    bound_key: Value,
    ceiling: Value,
    acting_for: Value,
}

/// The uid of a field that is there: `null` is not the same as left out.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Uuid>, D::Error> {
    Uuid::deserialize(d).map(Some)
}

/// Whose session it is. Another kind of caller is another `kind`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SessionPrincipal {
    User(SessionUser),
    Emergency(SessionEmergency),
}

/// The organization's emergency account, which no provider vouches for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionEmergency {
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
    /// When the provider issued the token it was made from.
    #[serde(with = "time::serde::rfc3339")]
    token_iat: OffsetDateTime,
    subject: String,
    groups: Groups,
    groups_are_names: bool,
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
    #[error("its {0} is not enforced yet")]
    NotEnforced(&'static str),
}

/// Why no session was made.
#[derive(Debug, thiserror::Error)]
pub enum NewSessionError {
    #[error("what the person signed in with has ended")]
    Ended,
    #[error("the session cannot be stored: {0}")]
    Damage(#[from] SessionDamage),
    #[error(transparent)]
    Token(#[from] PkiError),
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
}

impl StoredSession {
    /// A new session of a person whose provider vouched for them, and its token. It ends when what they
    /// signed in with does ([`Person::until`]), or after [`SignIn::lasts`] and at most
    /// [`MAX_SESSION_LIFE`] from the token's issue; nothing moves that end. None is made for who
    /// signed in with what has ended.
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
            let latest = from.token_iat.saturating_add(MAX_SESSION_LIFE);
            now.saturating_add(lasts).min(latest)
        });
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
        Self::new(token, at, principal, (now, person.until), client)
    }

    /// A new session of the emergency account `account` of the organization `org`, whose uid is `uid`,
    /// and its token. `code` is the id of the code that the account has answered.
    pub fn make_emergency(
        org: &Name,
        uid: Uuid,
        account: Uuid,
        code: &str,
        client: Name,
        now: OffsetDateTime,
    ) -> Result<(SessionToken, Self), NewSessionError> {
        let token = SessionToken::generate(Holder::emergency(org))?;
        let principal = SessionPrincipal::Emergency(SessionEmergency {
            org: org.clone(),
            uid,
            account,
            code: code.to_owned(),
            id: token.id().id().to_owned(),
        });
        let times = (now, now.saturating_add(EMERGENCY_SESSION_LIFE));
        Self::new(token, Owner::Organization(uid), principal, times, client)
    }

    fn new(
        token: SessionToken,
        at: Owner,
        principal: SessionPrincipal,
        (create_time, expire_time): (OffsetDateTime, OffsetDateTime),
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
            bound_key: Value::Null,
            ceiling: "none".into(),
            acting_for: Value::Null,
        };
        let session = Self::checked(record, at, token.id())?;
        Ok((token, session))
    }

    /// The session stored under `id` of `owner`: the organization there is now, by its uid, or the
    /// platform.
    pub fn decode(owner: Owner, id: &SessionId, value: &[u8]) -> Result<Self, SessionDamage> {
        Self::checked(read(value)?, owner, id)
    }

    /// As stored; `None` when that would be longer than a session is read.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let value = serde_json::to_vec(&self.0)?;
        Ok((value.len() <= MAX_SESSION_RECORD_LEN).then_some(value))
    }

    /// The one way to have a session.
    fn checked(record: Record, owner: Owner, id: &SessionId) -> Result<Self, SessionDamage> {
        for (field, unused) in [
            ("bound_key", record.bound_key.is_null()),
            ("ceiling", record.ceiling == "none"),
            ("acting_for", record.acting_for.is_null()),
        ] {
            if !unused {
                return Err(SessionDamage::NotEnforced(field));
            }
        }
        if record
            .owner_uid
            .map_or(Owner::Platform, Owner::Organization)
            != owner
        {
            return Err(SessionDamage::AnotherOwner);
        }
        let home = match &record.principal {
            SessionPrincipal::User(user) => match user.owner {
                ProviderOwner::Platform {} => Owner::Platform,
                ProviderOwner::Organization { uid, .. } => Owner::Organization(uid),
            },
            SessionPrincipal::Emergency(of) => Owner::Organization(of.uid),
        };
        // A guest: a person of one organization with a session at another.
        if owner != home {
            return Err(SessionDamage::NotEnforced("principal's owner"));
        }
        let is_one = match &record.principal {
            SessionPrincipal::User(user) => {
                !user.provider_uid.is_nil()
                    && user.provider_generation != 0
                    && Subject::new(&user.subject).is_ok()
            }
            SessionPrincipal::Emergency(of) => {
                !of.account.is_nil() && torngat_pki::unhex::<8>(&of.code).is_some()
            }
        };
        if torngat_pki::unhex::<32>(&record.secret_sha256).is_none()
            || home == Owner::Organization(Uuid::nil())
            || !is_one
        {
            return Err(SessionDamage::BadIdentity);
        }
        let holder = match &record.principal {
            SessionPrincipal::User(user) => Holder::person(user.provider_uid, &user.subject),
            SessionPrincipal::Emergency(of) => Holder::emergency(&of.org),
        };
        let is_another =
            matches!(&record.principal, SessionPrincipal::Emergency(of) if of.id != id.id());
        if holder != *id.holder() || is_another {
            return Err(SessionDamage::AnotherHolder);
        }
        let (create, expire) = (record.create_time, record.expire_time);
        let outlasts = match &record.principal {
            SessionPrincipal::User(user) => {
                user.token_iat > create.saturating_add(TOKEN_LEEWAY)
                    || expire > user.token_iat.saturating_add(MAX_SESSION_LIFE)
            }
            SessionPrincipal::Emergency(_) => {
                expire > create.saturating_add(EMERGENCY_SESSION_LIFE)
            }
        };
        if expire <= create || outlasts {
            return Err(SessionDamage::BadTimes);
        }
        Ok(Self(record))
    }

    /// What [`SessionToken::proves`] compares with.
    pub fn secret_sha256(&self) -> &str {
        &self.0.secret_sha256
    }

    /// Whether it is over at `now`, with no leeway.
    pub fn ended(&self, now: OffsetDateTime) -> bool {
        now >= self.0.expire_time
    }

    /// The caller it makes, who ends with it. `None`: its subject is none, which [`Self::checked`]
    /// lets no session have.
    pub fn person(&self) -> Option<Person> {
        let user = match &self.0.principal {
            SessionPrincipal::User(user) => user,
            SessionPrincipal::Emergency(of) => {
                return Some(Person {
                    owner: PersonOwner::Organization {
                        name: of.org.clone(),
                        uid: of.uid,
                    },
                    provider: Name::new(EMERGENCY_PROVIDER).ok()?,
                    provider_uid: of.account,
                    subject: Subject::new("account").ok()?,
                    groups: Groups::Stated(Vec::new()),
                    groups_are_names: false,
                    until: self.0.expire_time,
                    emergency: true,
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
            until: self.0.expire_time,
            emergency: false,
        })
    }

    /// The generation that the provider's record had. With another one the provider's settings are
    /// no longer those that the person signed in under. 0, which no record has, for the emergency
    /// account: who does not ask for [`Self::answered_code`] finds that nothing vouches for it.
    pub fn provider_generation(&self) -> u64 {
        match &self.0.principal {
            SessionPrincipal::User(user) => user.provider_generation,
            SessionPrincipal::Emergency(_) => 0,
        }
    }

    /// Of the emergency account's session, the id of the code that the account had answered at the
    /// sign-in: the session holds only while that is the one it has answered.
    pub fn answered_code(&self) -> Option<&str> {
        match &self.0.principal {
            SessionPrincipal::User(_) => None,
            SessionPrincipal::Emergency(of) => Some(&of.code),
        }
    }

    /// When they signed in: a person, when their token was issued.
    pub fn token_iat(&self) -> OffsetDateTime {
        match &self.0.principal {
            SessionPrincipal::User(user) => user.token_iat,
            SessionPrincipal::Emergency(_) => self.0.create_time,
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
