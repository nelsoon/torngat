//! Access for a time, as it is stored: who may ask for a role and who may approve it, and each request
//! (#557). Neither gives anything: what gives is the role binding that an approval makes
//! ([`BindingRecord::request`]).
//!
//! What is stored is read whole or not at all. A record that is not read lets nobody ask or approve,
//! and is removed by the id in its key.
//!
//! [`BindingRecord::request`]: crate::BindingRecord::request

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::access::{
    AccessError, AccessRequestKind, Actor, ApprovedAccess, AskedAccess, EligibilitySpec, EndCause,
    EndedAccess, Member, check_member, check_node, check_seconds, check_words,
};
use torngat_api::iam::{
    AccountRef, Identity, Node, NodeKind, RoleOwner, present, valid_principal_id,
};
use torngat_api::identity::Groups;
use torngat_api::is_hidden;
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

use crate::decide::Who;
use crate::record::{Misread, exactly, written};
use crate::{Format, PersonOwner, Principal};

/// Longest eligibility as stored, in bytes: every one that a request can ask for fits.
pub const MAX_ELIGIBILITY_RECORD_LEN: usize = 8 * 1024;
/// Longest request as stored, in bytes: every one fits, with all that can become of it.
pub const MAX_ACCESS_REQUEST_RECORD_LEN: usize = 8 * 1024;
/// Longest text of who approved or ended a request, in bytes: every [`Principal::author`] fits.
pub const MAX_ACCESS_AUTHOR_LEN: usize = 768;

/// The roles that support asks for, the lesser first.
pub(crate) const SUPPORT_ROLES: [&str; 2] = ["viewer", "editor"];

/// Why what is stored of an eligibility or a request is not read. For the log: it repeats nothing of
/// what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessDamage {
    #[error(transparent)]
    Misread(#[from] Misread),
    #[error("it states another id, organization or kind of request than its key's")]
    Elsewhere,
    #[error("a uid is missing, or is not the organization's")]
    Uid,
    #[error(transparent)]
    OutOfBounds(#[from] AccessError),
    #[error("who asked, and by what, are not of one kind of request")]
    Asker,
    #[error("the time for an answer is over when it is asked")]
    AnswerBy,
    #[error("more was approved than was asked, or by nobody who can")]
    Approved,
    #[error("how it ended is not how a request ends")]
    Ended,
}

/// An eligibility as stored, at-rest format version 1: JSON with these fields and no other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityRecord {
    pub v: Format,
    /// The id in its key too.
    pub uid: Uuid,
    /// The organization, or a folder or a project of it.
    pub node: Node,
    /// The uid of the object that had the node's name.
    pub node_uid: Uuid,
    /// Each of the people with the uid of their provider's record.
    pub spec: EligibilitySpec,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
}

impl EligibilityRecord {
    /// The record stored in the organization `org` under the id `id`.
    pub fn decode(org: &str, id: &str, value: &[u8]) -> Result<Self, AccessDamage> {
        let read: Self = exactly(value, MAX_ELIGIBILITY_RECORD_LEN)?;
        read.check()?;
        if read.uid.to_string() != id || !is_in(&read.node, org) {
            return Err(AccessDamage::Elsewhere);
        }
        Ok(read)
    }

    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, AccessDamage> {
        self.check()?;
        Ok(written(self, MAX_ELIGIBILITY_RECORD_LEN)?)
    }

    /// Whether `who` is one of those it names, as who may ask or as an approver.
    pub fn names(&self, who: &Who) -> bool {
        self.lets_ask(who) || self.lets_approve(who)
    }

    /// Whether `who` is the one who may ask by it, or one of that group.
    pub fn lets_ask(&self, who: &Who) -> bool {
        is_member(&self.spec.principal, who)
    }

    /// Whether `who` is one of its approvers. Never of what they asked for themself, which the request
    /// says.
    pub fn lets_approve(&self, who: &Who) -> bool {
        self.spec.approvers.iter().any(|m| is_member(m, who))
    }

    /// Whether `request` is one that this lets who asked it ask: its role, its place or one in it, its time.
    /// Of a group it is only the provider that is compared: who is in it now a record does not say. Nor
    /// what is in a folder, which the handler that approves checks ([`is_lesser`]).
    pub fn lets(&self, request: &AccessRequestRecord) -> bool {
        let (spec, asked) = (&self.spec, &request.asked);
        let named = spec.principal.identity();
        let Actor::User(who) = &request.asker else {
            return false;
        };
        let is_theirs = matches!(spec.principal, Member::Group(_)) || named.id == who.id;
        let role = (&spec.role, spec.role_owner, spec.role_uid);
        let is_there = match asked.node == self.node {
            true => asked.node_uid == self.node_uid,
            false => is_lesser(&asked.node, &self.node),
        };
        is_theirs
            && named.provider_uid == who.provider_uid
            && role == (&asked.role, asked.role_owner, asked.role_uid)
            && is_there
            && asked.seconds <= spec.max_seconds
    }

    /// Whether both let the same ask for the same role in the same place, for however long and whoever
    /// approves.
    pub fn lets_as(&self, other: &Self) -> bool {
        let of = |r: &Self| (r.node_uid, r.spec.role_owner, r.spec.role_uid);
        of(self) == of(other)
            && self.spec.role == other.spec.role
            && self.spec.principal == other.spec.principal
    }

    fn check(&self) -> Result<(), AccessDamage> {
        let spec = &self.spec;
        spec.check_on(&self.node)?;
        let mut members = [&spec.principal].into_iter().chain(&spec.approvers);
        let named = members.all(|m| is_there(m.identity().provider_uid));
        let role = role_is_named(spec.role_owner, spec.role_uid);
        if self.uid.is_nil() || self.node_uid.is_nil() || !named || !role {
            return Err(AccessDamage::Uid);
        }
        Ok(())
    }
}

/// Whether `node`, by its path alone, can be in `of`, and is not that itself. A folder or a project counts
/// as less than any folder of its organization: which one it is in only the tree says.
fn is_lesser(node: &Node, of: &Node) -> bool {
    matches!(of.kind(), NodeKind::Organization | NodeKind::Folder)
        && matches!(node.kind(), NodeKind::Folder | NodeKind::Project)
        && node.org() == of.org()
}

/// A request as stored, at-rest format version 1: JSON with these fields and no other.
///
/// A member's is under `orgs/<org>/requests/<uid>` and support's under `orgs/<org>/supportrequests/<uid>`,
/// so that the operators' program can be let write those alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestRecord {
    pub v: Format,
    /// The id in its key too.
    pub uid: Uuid,
    /// The uid of the organization.
    pub org_uid: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub request_time: OffsetDateTime,
    pub kind: AccessRequestKind,
    pub asker: Actor,
    /// What a member asked by; absent for support.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub eligibility: Option<Uuid>,
    pub reason: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub reference: Option<String>,
    /// Never changed.
    pub asked: AskedAccess,
    /// Without an answer by then, it is over.
    #[serde(with = "time::serde::rfc3339")]
    pub answer_by: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub approved: Option<ApprovedAccess>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub ended: Option<EndedAccess>,
}

impl AccessRequestRecord {
    /// The record stored in the organization `org`, among the requests of `kind`, under the id `id`.
    pub fn decode(
        org: &str,
        kind: AccessRequestKind,
        id: &str,
        value: &[u8],
    ) -> Result<Self, AccessDamage> {
        let read: Self = exactly(value, MAX_ACCESS_REQUEST_RECORD_LEN)?;
        read.check()?;
        if read.kind != kind || read.uid.to_string() != id || !is_in(&read.asked.node, org) {
            return Err(AccessDamage::Elsewhere);
        }
        Ok(read)
    }

    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, AccessDamage> {
        self.check()?;
        Ok(written(self, MAX_ACCESS_REQUEST_RECORD_LEN)?)
    }

    /// How it is over at `now`, stored or by the time alone: nobody writes that. `None`: it waits for an
    /// answer, or what was approved runs.
    pub fn over(&self, now: OffsetDateTime) -> Option<EndedAccess> {
        if self.ended.is_some() {
            return self.ended.clone();
        }
        let (cause, time) = match &self.approved {
            Some(approved) => (EndCause::Expired, approved.until),
            None => (EndCause::Unanswered, self.answer_by),
        };
        (now >= time).then_some(EndedAccess {
            cause,
            by: None,
            who: None,
            time,
        })
    }

    pub fn is_asked_by(&self, who: &Who) -> bool {
        is_actor(&self.asker, who)
    }

    /// Whether `who` asked, approved or ended it.
    pub fn is_of(&self, who: &Who) -> bool {
        let approved = self.approved.iter().map(|a| &a.who);
        let ended = self.ended.iter().filter_map(|e| e.who.as_ref());
        let mut theirs = [&self.asker].into_iter().chain(approved).chain(ended);
        theirs.any(|a| is_actor(a, who))
    }

    fn check(&self) -> Result<(), AccessDamage> {
        check_words(&self.reason, self.reference.as_deref())?;
        let asked = &self.asked;
        check_node(&asked.node)?;
        check_seconds(asked.seconds)?;
        match asked.role_owner {
            None => asked.role.check_on(asked.node.kind()),
            Some(owner) => owner.check_on(&asked.role, asked.node.kind()),
        }
        .map_err(AccessError::from)?;
        let uids = [self.uid, self.org_uid, asked.node_uid];
        if uids.iter().any(Uuid::is_nil)
            || asked.node.kind() == NodeKind::Organization && asked.node_uid != self.org_uid
            || !role_is_named(asked.role_owner, asked.role_uid)
        {
            return Err(AccessDamage::Uid);
        }
        if self.answer_by <= self.request_time {
            return Err(AccessDamage::AnswerBy);
        }
        self.check_asker()?;
        if (self.approved.as_ref()).is_some_and(|a| !self.is_within(a)) {
            return Err(AccessDamage::Approved);
        }
        if (self.ended.as_ref()).is_some_and(|e| !self.is_an_end(e)) {
            return Err(AccessDamage::Ended);
        }
        Ok(())
    }

    /// A member asks by an eligibility, and support, which is an administrator's key, by none and for
    /// one of the roles that every organization has.
    fn check_asker(&self) -> Result<(), AccessDamage> {
        let is_of_kind = match (self.kind, &self.asker) {
            (AccessRequestKind::Member, Actor::User(who)) => {
                check_member(who)?;
                is_there(who.provider_uid) && is_there(self.eligibility)
            }
            (AccessRequestKind::Support, Actor::AdminKey { .. }) => {
                self.eligibility.is_none()
                    && self.asked.role_owner.is_none()
                    && SUPPORT_ROLES.contains(&self.asked.role.as_str())
                    && self.is_somebody(&self.asker)
            }
            _ => false,
        };
        is_of_kind.then_some(()).ok_or(AccessDamage::Asker)
    }

    /// Whether what was approved is what was asked or less, by all that the two say, and by somebody of
    /// the organization. Whether it is in the folder that was asked the handler that approves checks
    /// ([`is_lesser`]).
    fn is_within(&self, approved: &ApprovedAccess) -> bool {
        let asked = &self.asked;
        let (from, to) = (&asked.node, &approved.node);
        let place = if from == to {
            asked.node_uid == approved.node_uid
        } else {
            is_lesser(to, from)
        };
        // Of support alone, less: a member's role is the eligibility's.
        let role = approved.role == asked.role
            || self.kind == AccessRequestKind::Support
                && approved.role.as_str() == SUPPORT_ROLES[0];
        let lasts = Duration::seconds(i64::from(approved.seconds));
        place
            && role
            && is_author(&approved.by)
            && self.can_answer(&approved.who)
            && !self.is_asker(&approved.who)
            && check_seconds(approved.seconds).is_ok()
            && approved.seconds <= asked.seconds
            && approved.time.checked_add(lasts) == Some(approved.until)
            && !approved.node_uid.is_nil()
            && !approved.binding.is_nil()
    }

    /// Whether what waited, or what was approved, ends so.
    fn is_an_end(&self, end: &EndedAccess) -> bool {
        end.cause != EndCause::Other
            && end.cause.is_after_approval() == self.approved.is_some()
            && end.cause.is_by_somebody() == end.by.is_some()
            && end.by.as_deref().is_none_or(is_author)
            && match &end.who {
                None => end.by.is_none(),
                Some(who) if end.cause == EndCause::Denied => {
                    end.by.is_some() && self.can_answer(who)
                }
                Some(who) => end.by.is_some() && self.is_somebody(who),
            }
    }

    /// Whether `who` can answer the request: a person of the organization, and support's its emergency
    /// account too, which repairs and hands out no role to a member.
    pub fn can_answer(&self, who: &Actor) -> bool {
        match who {
            Actor::User(person) => person.organization.is_none() && self.is_somebody(who),
            Actor::EmergencyAccount {} => self.kind == AccessRequestKind::Support,
            Actor::ServiceAccount(_) | Actor::AdminKey { .. } => false,
        }
    }

    /// Whether `who` is the person who asked, by the uid of their provider and their identifier.
    fn is_asker(&self, who: &Actor) -> bool {
        match (&self.asker, who) {
            (Actor::User(asker), Actor::User(who)) => {
                (asker.provider_uid, &asker.id) == (who.provider_uid, &who.id)
            }
            _ => false,
        }
    }

    /// Whether `who` has what tells them from any other. A guest who has a role can end what was
    /// approved.
    fn is_somebody(&self, who: &Actor) -> bool {
        match who {
            Actor::User(who) => {
                who.is_proper_in(self.asked.node.org())
                    && valid_principal_id(&who.id)
                    && is_there(who.provider_uid)
            }
            Actor::EmergencyAccount {} => true,
            Actor::ServiceAccount(account) => {
                is_there(account.account_uid) && account.owner.node().org() == self.asked.node.org()
            }
            Actor::AdminKey { fingerprint, .. } => AdminFingerprint::parse(fingerprint).is_ok(),
        }
    }
}

/// Whether `text` can be what a record says of who did something. With a bound, what is stored of a request
/// that was approved leaves room for how it ends.
fn is_author(text: &str) -> bool {
    text.len() <= MAX_ACCESS_AUTHOR_LEN && !text.contains(is_hidden)
}

/// Who `by` is, for a record of the organization that has the uid `org`: a person or a service account by
/// their uids, a guest with their own organization, an administrator's key by its fingerprint. The emergency
/// account, which is a person to the rest of the code, never as one. `None`: a person of the platform, of
/// whom no record says anything yet, and support, which on the customers' API neither asks nor answers.
pub fn actor(by: &Principal, org: Uuid) -> Option<Actor> {
    match by {
        Principal::AdminKey { name, fingerprint } => Some(Actor::AdminKey {
            label: name.clone(),
            fingerprint: fingerprint.to_string(),
        }),
        Principal::ServiceAccount { account, .. } => Some(Actor::ServiceAccount(AccountRef {
            owner: account.owner.clone(),
            account: account.name.clone(),
            account_uid: Some(account.uid),
        })),
        Principal::Support { .. } => None,
        Principal::User(person) if person.emergency => Some(Actor::EmergencyAccount {}),
        Principal::User(person) => match &person.owner {
            PersonOwner::Platform => None,
            PersonOwner::Organization { name, uid } => {
                let home = (*uid != org).then(|| (name.clone(), *uid));
                let (organization, organization_uid) = home.unzip();
                Some(Actor::User(Identity {
                    organization,
                    organization_uid,
                    provider: person.provider.clone(),
                    provider_uid: Some(person.provider_uid),
                    id: person.subject.as_str().to_owned(),
                }))
            }
        },
    }
}

/// Whether `who` is the person, the account or the emergency account that `actor` says, by uid. No key
/// is, as whoever has one reads all there is.
fn is_actor(actor: &Actor, who: &Who) -> bool {
    match (actor, who) {
        (Actor::User(one), Who::User(user)) => {
            !user.emergency && one.provider_uid == Some(user.provider_uid) && one.id == user.id
        }
        (Actor::EmergencyAccount {}, Who::User(user)) => user.emergency,
        (Actor::ServiceAccount(one), Who::Account(account)) => one.account_uid == Some(account.uid),
        _ => false,
    }
}

/// Whether `who` is the person that `member` names, or one of that group: by the uid of their provider,
/// so never somebody of another organization. Whoever does not state their groups is in none.
fn is_member(member: &Member, who: &Who) -> bool {
    let Who::User(user) = who else {
        return false;
    };
    let named = match (member, &user.groups) {
        (Member::User(to), _) => to.id == user.id,
        (Member::Group(to), Groups::Stated(groups)) => groups.contains(&to.id),
        (Member::Group(_), _) => false,
    };
    named && !user.emergency && member.identity().provider_uid == Some(user.provider_uid)
}

fn is_there(uid: Option<Uuid>) -> bool {
    uid.is_some_and(|u| !u.is_nil())
}

/// A custom role has a uid, and a predefined one none.
fn role_is_named(owner: Option<RoleOwner>, uid: Option<Uuid>) -> bool {
    match owner {
        None => uid.is_none(),
        Some(_) => is_there(uid),
    }
}

fn is_in(node: &Node, org: &str) -> bool {
    node.org().is_some_and(|o| o.as_str() == org)
}
