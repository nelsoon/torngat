//! What is stored of a local user, beside the account that they sign in with: who they are, whether they
//! may sign in, and the number that ends their sessions.
//!
//! A user is known by their uid, which is given once. Their name is what they are found by today: it can
//! change, and be another user's later. So the uid is stored at the name's place too ([`User::at_name`]).
//!
//! Each act gives the record to store, or `None` when there is nothing to change: then nothing is
//! written.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, serde::rfc3339};
use uuid::Uuid;

use crate::Refused;
use crate::account::{MAX_RECORD_LEN, decode, encode};
use crate::stored::{VERSION, version};

/// Characters of a user's name, which is one part of a key.
const MAX_USER_NAME: usize = 63;
/// Bytes of the name that is shown.
pub const MAX_DISPLAY_NAME: usize = 64;
/// Groups that one user is in.
pub const MAX_GROUPS: usize = 32;

/// A local user of an organization. No secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    #[serde(deserialize_with = "version")]
    version: u32,
    organization: Uuid,
    uid: Uuid,
    name: String,
    display_name: String,
    disabled: bool,
    /// A session counts while this is what it was at the sign-in.
    generation: NonZeroU64,
    /// The uids of the groups that they are in ([`crate::Group`]), in their order, each once.
    groups: Vec<Uuid>,
    #[serde(with = "rfc3339")]
    create_time: OffsetDateTime,
    created_by: String,
}

/// What is stored at a name's place.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AtName {
    #[serde(deserialize_with = "version")]
    version: u32,
    uid: Uuid,
}

impl AtName {
    /// What says that the name is of `uid`.
    pub(crate) fn of(uid: Uuid) -> Result<Vec<u8>, Refused> {
        encode(&Self {
            version: VERSION,
            uid,
        })
    }

    pub(crate) fn uid(value: &[u8]) -> Option<Uuid> {
        decode(value).map(|at: Self| at.uid)
    }
}

shows_nothing!(User);

/// Of the form that every name in the API has: a lowercase letter, then such letters, digits and `-`, which
/// is not the last.
pub(crate) fn is_name(name: &str) -> bool {
    let part = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    name.len() <= MAX_USER_NAME
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.ends_with('-')
        && name.bytes().all(part)
}

pub(crate) fn is_shown(name: &str) -> bool {
    name.len() <= MAX_DISPLAY_NAME && !name.chars().any(char::is_control)
}

impl User {
    /// A user as they are created. `uid` was never given before; `created_by` is for people to read.
    pub fn new(
        organization: Uuid,
        uid: Uuid,
        name: &str,
        display_name: &str,
        created_by: &str,
        now: OffsetDateTime,
    ) -> Result<Self, Refused> {
        let new = Self {
            version: VERSION,
            organization,
            uid,
            name: name.to_owned(),
            display_name: display_name.to_owned(),
            disabled: false,
            generation: NonZeroU64::MIN,
            groups: Vec::new(),
            create_time: now,
            created_by: created_by.to_owned(),
        };
        new.is_whole().then_some(new).ok_or(Refused::Malformed)
    }

    /// The user stored for `organization` at the place of `uid`; `None` when it is another's or cannot be
    /// read. Then nobody is let in by it.
    pub fn decode(organization: Uuid, uid: Uuid, value: &[u8]) -> Option<Self> {
        let user: Self = decode(value)?;
        let its = (user.organization, user.uid) == (organization, uid);
        (its && user.is_whole()).then_some(user)
    }

    /// Refused when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let value = encode(self)?;
        let fits = value.len() <= MAX_RECORD_LEN;
        fits.then_some(value).ok_or(Refused::Unusable)
    }

    fn is_whole(&self) -> bool {
        is_name(&self.name)
            && is_shown(&self.display_name)
            && self.groups.len() <= MAX_GROUPS
            && self.groups.is_sorted_by(|a, b| a < b)
    }

    /// What is stored at the place of the user's name.
    pub fn at_name(&self) -> Result<Vec<u8>, Refused> {
        AtName::of(self.uid)
    }

    /// The uid in what is stored at a name's place. The user at the place of that uid is the one of the name
    /// only if [`User::name`] says so too.
    pub fn uid_at_name(value: &[u8]) -> Option<Uuid> {
        AtName::uid(value)
    }

    pub fn uid(&self) -> Uuid {
        self.uid
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Kept in each session: one that has another number is over.
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    pub fn groups(&self) -> &[Uuid] {
        &self.groups
    }

    pub fn create_time(&self) -> OffsetDateTime {
        self.create_time
    }

    pub fn created_by(&self) -> &str {
        &self.created_by
    }

    /// The user under these names. What is stored at the place of the name moves with it, in the same write.
    /// Sessions stay.
    pub fn renamed(&self, name: &str, display_name: &str) -> Result<Option<Self>, Refused> {
        let after = Self {
            name: name.to_owned(),
            display_name: display_name.to_owned(),
            ..self.clone()
        };
        if !after.is_whole() {
            return Err(Refused::Malformed);
        }
        Ok((after != *self).then_some(after))
    }

    /// The user once disabled: signs in no more, and every session is over, also after an
    /// [`User::enabled`]. Who is disabled already is not signed out a second time.
    pub fn disabled(&self) -> Option<Self> {
        (!self.disabled).then(|| Self {
            disabled: true,
            ..self.signed_out()
        })
    }

    pub fn enabled(&self) -> Option<Self> {
        self.disabled.then(|| Self {
            disabled: false,
            ..self.clone()
        })
    }

    /// The user in the group too, with every session over, as a session has the groups of its sign-in; `None`:
    /// they are in it.
    pub fn added_to(&self, group: Uuid) -> Result<Option<Self>, Refused> {
        let Err(at) = self.groups.binary_search(&group) else {
            return Ok(None);
        };
        if self.groups.len() >= MAX_GROUPS {
            return Err(Refused::Full);
        }
        let mut after = self.signed_out();
        after.groups.insert(at, group);
        Ok(Some(after))
    }

    /// The user without the group, with every session over; `None`: they are not in it.
    pub fn removed_from(&self, group: Uuid) -> Option<Self> {
        let at = self.groups.binary_search(&group).ok()?;
        let mut after = self.signed_out();
        after.groups.remove(at);
        Some(after)
    }

    /// The user with every session over. It changes something each time: with a new code, a passkey taken
    /// away, or by itself.
    #[must_use]
    pub fn signed_out(&self) -> Self {
        // After the highest number comes the first again: also of a record that another hand wrote, a user
        // can always be disabled, and no session of the number before is one of the number after.
        let next = self.generation.checked_add(1).unwrap_or(NonZeroU64::MIN);
        Self {
            generation: next,
            ..self.clone()
        }
    }
}
