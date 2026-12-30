//! Whether what somebody gives can come back to them. What is held only for a time is given to others alone
//! (owner's decision Q838): else whoever has `admin` for an hour would keep it.

use torngat_api::Name;
use torngat_api::iam::Principal as Grantee;
use torngat_api::identity::Groups;

use crate::{PersonOwner, Principal};

/// Whom something that is given can reach, of its giver and others. The later, the nearer to the giver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// Others, or a new role, which nobody has yet.
    Others,
    /// It names a group of the giver's own provider, and their session does not say which they are in.
    PerhapsGiver,
    /// The giver, or a group that they are in.
    Giver,
    /// A role that is there: they may have it, or others may give it to them.
    StoredRole,
    /// Whoever has a role where something is moved to, which they can be.
    Place,
}

impl Reach {
    /// Whom `to`, as a request on `org` names them, are to `by`. Compared by the names, which a request has
    /// alone: a provider that was made again under its name is taken for theirs, which only refuses more.
    pub fn of<'a>(by: &Principal, org: &Name, to: impl IntoIterator<Item = &'a Grantee>) -> Self {
        let each = to.into_iter().map(|to| Self::of_one(by, org, to));
        each.max().unwrap_or(Self::Others)
    }

    fn of_one(by: &Principal, org: &Name, to: &Grantee) -> Self {
        let Principal::User(person) = by else {
            return Self::Others;
        };
        let PersonOwner::Organization { name: home, .. } = &person.owner else {
            return Self::Others;
        };
        let (Grantee::User(who) | Grantee::Group(who)) = to else {
            return Self::Others;
        };
        if person.super_admin
            || who.organization.as_ref().unwrap_or(org) != home
            || who.provider != person.provider
        {
            return Self::Others;
        }
        let is_them = match (to, &person.groups) {
            (Grantee::Group(_), Groups::NotStated) => return Self::PerhapsGiver,
            (Grantee::Group(_), Groups::Stated(groups)) => groups.contains(&who.id),
            _ => who.id == person.subject.as_str(),
        };
        if is_them { Self::Giver } else { Self::Others }
    }
}
