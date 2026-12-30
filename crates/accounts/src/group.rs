//! What is stored of a group of local users. Who is in it is in each user's own record ([`crate::User`]).
//!
//! A group is known by its uid, which is given once; its name can change, and be another group's later, as a
//! user's can.

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, serde::rfc3339};
use uuid::Uuid;

use crate::Refused;
use crate::account::{MAX_RECORD_LEN, decode, encode};
use crate::stored::{VERSION, version};
use crate::user::{AtName, is_name, is_shown};

/// A group of an organization's local users. No secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    #[serde(deserialize_with = "version")]
    version: u32,
    organization: Uuid,
    uid: Uuid,
    name: String,
    display_name: String,
    #[serde(with = "rfc3339")]
    create_time: OffsetDateTime,
    created_by: String,
}

shows_nothing!(Group);

impl Group {
    /// A group as it is created. `uid` was never given before; `created_by` is for people to read.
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
            create_time: now,
            created_by: created_by.to_owned(),
        };
        new.is_whole().then_some(new).ok_or(Refused::Malformed)
    }

    /// The group stored for `organization` at the place of `uid`; `None` when it is another's or cannot be
    /// read.
    pub fn decode(organization: Uuid, uid: Uuid, value: &[u8]) -> Option<Self> {
        let group: Self = decode(value)?;
        let its = (group.organization, group.uid) == (organization, uid);
        (its && group.is_whole()).then_some(group)
    }

    /// Refused when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let value = encode(self)?;
        let fits = value.len() <= MAX_RECORD_LEN;
        fits.then_some(value).ok_or(Refused::Unusable)
    }

    fn is_whole(&self) -> bool {
        is_name(&self.name) && is_shown(&self.display_name)
    }

    /// What is stored at the place of the group's name.
    pub fn at_name(&self) -> Result<Vec<u8>, Refused> {
        AtName::of(self.uid)
    }

    /// The uid in what is stored at a name's place, as [`crate::User::uid_at_name`].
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

    pub fn create_time(&self) -> OffsetDateTime {
        self.create_time
    }

    pub fn created_by(&self) -> &str {
        &self.created_by
    }

    /// The group under these names; `None`: it has them. What is stored at the place of the name moves with
    /// it, in the same write.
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
}
