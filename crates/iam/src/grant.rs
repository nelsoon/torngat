//! A role binding as it is stored. A binding only ever gives, so one that cannot be read gives
//! nothing and is passed over alone ([`crate::standing`]); the id in its key still revokes it.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use torngat_api::access::MAX_ACCESS_SECONDS;
use torngat_api::iam::{
    MAX_ROLE_BINDING_RECORD_LEN, Node, Origin, Principal, RoleName, RoleOwner, present,
};
use uuid::Uuid;

use crate::access::SUPPORT_ROLES;
use crate::{Condition, Format, Formula, MAX_CONDITION_LEN};

/// A role binding as stored, at-rest format version 1: JSON with these fields and no other. What a
/// later release adds could narrow what it gives, so it is never left out: such a record is not
/// read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingRecord {
    pub v: Format,
    /// The id in its key too.
    pub uid: Uuid,
    pub node: Node,
    /// The uid of the object that had the node's name; absent on the platform alone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub node_uid: Option<Uuid>,
    pub role: RoleName,
    /// Absent for a predefined role.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_owner: Option<RoleOwner>,
    /// Absent for a predefined role.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_uid: Option<Uuid>,
    /// With the uid of the provider's record, or of the account.
    pub principal: Principal,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
    pub origin: Origin,
    /// The request whose approval made it: there exactly when `origin` says so.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub request: Option<Uuid>,
    /// Absent: it gives its role whatever the tags and the time are. A release from before there were
    /// conditions does not read a record with one, which gives nothing there.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<Condition>,
}

impl BindingRecord {
    /// The record in `value`; `None` when it is not one that [`Self::encode`] writes, but for the
    /// order of its fields and the word of an unknown owner. The title of a condition never damages
    /// it: one that no request could have is left blank, and is not measured, but for the bound of all
    /// that is read here.
    fn decode(value: &[u8]) -> Option<Self> {
        if value.len() > MAX_ROLE_BINDING_RECORD_LEN + MAX_CONDITION_LEN {
            return None;
        }
        let mut record: Self = serde_json::from_slice(value).ok()?;
        // serde takes other forms too, such as an array of the fields in their order.
        let mut stored: Value = serde_json::from_slice(value).ok()?;
        if !record.is_as_made() {
            return None;
        }
        if record.role_owner == Some(RoleOwner::Other) {
            *stored.get_mut("role_owner")? = serde_json::to_value(RoleOwner::Other).ok()?;
        }
        if serde_json::to_value(&record).ok()? != stored {
            return None;
        }
        let mut len = value.len();
        if let Some(c) = record.condition.as_mut().filter(|c| !c.has_title()) {
            let title = serde_json::to_vec(&c.title).ok()?.len();
            len = len.saturating_sub(title - r#""""#.len());
            c.title.clear();
        }
        record.fits(len).then_some(record)
    }

    /// Whether it is one that its origin makes. An approval's names its request, is for one person of the
    /// organization itself or for support, and ends after it was made, within the longest time that can be
    /// asked for: one that does not would give its role for good. Nothing else gives support a role.
    fn is_as_made(&self) -> bool {
        match (self.origin, self.request) {
            (Origin::Other, _) | (Origin::Approval, None) => false,
            (Origin::Approval, Some(request)) => {
                !request.is_nil()
                    && match &self.principal {
                        Principal::User(who) => who.organization.is_none(),
                        Principal::PlatformSupport {} => self.is_for_support(),
                        Principal::Group(_) | Principal::ServiceAccount(_) => false,
                    }
                    && self.formula().and_then(Formula::end).is_some_and(|end| {
                        let lasts = end - self.create_time;
                        lasts.is_positive()
                            && lasts <= Duration::seconds(i64::from(MAX_ACCESS_SECONDS))
                    })
            }
            (_, request) => {
                request.is_none() && !matches!(self.principal, Principal::PlatformSupport {})
            }
        }
    }

    /// Whether its role is one that support can have, in an organization.
    fn is_for_support(&self) -> bool {
        self.node.org().is_some()
            && self.role_owner.is_none()
            && SUPPORT_ROLES.contains(&self.role.as_str())
    }

    /// Whether it may be `len` bytes long: its condition has a bound of its own, and takes none of the
    /// rest's.
    fn fits(&self, len: usize) -> bool {
        let condition = match &self.condition {
            None => Some(0),
            Some(c) => c.stored_len(),
        };
        condition.is_some_and(|c| len <= MAX_ROLE_BINDING_RECORD_LEN + c)
    }

    /// As stored; `None` when it is not to be: it would be longer than a binding is read, or would
    /// lose a word this version does not know ([`RoleOwner::Other`]), or it is not one that its
    /// origin makes.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let value = serde_json::to_vec(self)?;
        let kept = self.role_owner != Some(RoleOwner::Other)
            && self.is_as_made()
            && self.condition.as_ref().is_none_or(Condition::has_title);
        Ok((kept && self.fits(value.len())).then_some(value))
    }

    /// What must be true for it to give its role.
    pub fn formula(&self) -> Option<&Formula> {
        self.condition.as_ref().map(|c| &c.formula)
    }

    /// Whether an approval made it and its time is over at `now`: it gives nothing any more.
    pub fn ran_out(&self, now: OffsetDateTime) -> bool {
        let end = self.formula().and_then(Formula::end);
        self.origin == Origin::Approval && end.is_some_and(|end| end <= now)
    }

    /// Whether both give the same: all that a request says of a binding is equal, so that a node
    /// needs only one of the two. Every field is named, for a new one to be decided here.
    pub fn gives_as(&self, other: &Self) -> bool {
        let Self {
            v: _,
            uid: _,
            node: _,
            node_uid: _,
            role,
            role_owner,
            role_uid,
            principal,
            create_time: _,
            created_by: _,
            origin: _,
            request: _,
            // Its title says nothing of what it gives.
            condition: _,
        } = self;
        *role == other.role
            && *role_owner == other.role_owner
            && *role_uid == other.role_uid
            && *principal == other.principal
            && self.formula() == other.formula()
    }
}

/// A role binding as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBinding {
    /// The id in its key, which revokes it: there also when the rest cannot be read.
    pub id: String,
    /// `None`: it does not decode.
    pub binding: Option<BindingRecord>,
}

impl StoredBinding {
    /// What is stored under the id `id`. That the record states the same id is for
    /// [`crate::standing`] to say, with all else that makes a binding give nothing.
    pub fn decode(id: &str, value: &[u8]) -> Self {
        Self {
            id: id.to_owned(),
            binding: BindingRecord::decode(value),
        }
    }
}
