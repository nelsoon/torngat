//! A person who signed in with an identity provider, an organization's or the platform's.

use std::fmt::{self, Write as _};
use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::iam::valid_principal_id;
use torngat_api::identity::Groups;
use uuid::Uuid;

/// A person that an identity provider vouched for. Who they are is whose provider it is (the
/// platform, or an organization's uid), the provider's uid and the subject; the names are for
/// people.
///
/// Shown, in `Debug` too, as `user:orgs/<organization>/<provider>/"<subject>"` or
/// `user:platform/<provider>/"<subject>"`: never the groups nor the end. No administrator key's
/// name has a `:`, so no person passes for a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Person {
    /// Whose provider it is: the person is nobody anywhere else.
    pub owner: PersonOwner,
    pub provider: Name,
    /// The uid of the provider's record.
    pub provider_uid: Uuid,
    pub subject: Subject,
    pub groups: Groups,
    /// Whether the provider names groups by a name that another group can have later, as its record
    /// said when the person was checked. Nothing is decided by it.
    pub groups_are_names: bool,
    /// When what they signed in with ends.
    pub until: OffsetDateTime,
    /// Whether it is the organization's emergency account and not somebody a provider vouched for: the
    /// uid is then the account's, and no provider has it.
    pub emergency: bool,
}

/// Whose identity provider vouched for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonOwner {
    /// The platform's: an operator.
    Platform,
    Organization {
        name: Name,
        uid: Uuid,
    },
}

impl fmt::Display for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("user:")?;
        match &self.owner {
            PersonOwner::Platform => f.write_str("platform")?,
            PersonOwner::Organization { name, .. } => write!(f, "orgs/{name}")?,
        }
        write!(f, "/{}/{}", self.provider, self.subject)
    }
}

impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A person's identifier at their identity provider, compared byte for byte. The provider chose
/// the text (it can be an e-mail address, or read like anything else), so it is shown in quotes,
/// with a `\` before each `"` and `\` in it; nothing else needs an escape, as no identifier has a
/// control or a hidden character. Cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subject(Arc<str>);

/// What is wrong with an identifier. It does not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a person's identifier is empty, too long, or has control or hidden characters")]
pub struct BadSubject;

impl Subject {
    /// The bounds are those of the identifier in a grant ([`valid_principal_id`]).
    pub fn new(id: &str) -> Result<Self, BadSubject> {
        if valid_principal_id(id) {
            Ok(Self(id.into()))
        } else {
            Err(BadSubject)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for c in self.as_str().chars() {
            if matches!(c, '"' | '\\') {
                f.write_char('\\')?;
            }
            f.write_char(c)?;
        }
        f.write_char('"')
    }
}
