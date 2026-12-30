//! Where an organization's local users are stored (#557). What the records say is of `torngat-accounts`.
//!
//! The customers' API writes all of them. A user, their account and their code are under the user's uid, in
//! the form that a uid has everywhere else (36 characters, lowercase), and never move. So is a group of them.
//! The place of a name has the uid.

use torngat_api::Name;
use uuid::Uuid;

/// What stands for the provider in the name of an organization's local user, who has none
/// (`user:orgs/acme/local/"<uid>"`). No provider of an organization gets this name, so that whoever one
/// vouches for is never taken for a local user. The provider's uid is then the organization's own.
pub const LOCAL_PROVIDER: &str = "local";

/// The uid that `id` is, as the identifier of a local user; `None`: it is no uid, or not in the form that
/// their records are under.
pub fn local_uid(id: &str) -> Option<Uuid> {
    let uid = Uuid::try_parse(id).ok()?;
    (uid.to_string() == id).then_some(uid)
}

fn of<'a>(org: &'a Name, kind: &'a str, last: &'a str) -> (&'static str, [&'a str; 5]) {
    ("iam", ["orgs", org.as_str(), "local", kind, last])
}

/// Who the user is, from the keyspace on.
pub fn local_user_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "users", uid)
}

/// The uid of the user who has the name now.
pub fn local_user_name_path<'a>(org: &'a Name, name: &'a Name) -> (&'static str, [&'a str; 5]) {
    of(org, "usernames", name.as_str())
}

/// Which group it is.
pub fn local_group_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "groups", uid)
}

/// The uid of the group that has the name now.
pub fn local_group_name_path<'a>(org: &'a Name, name: &'a Name) -> (&'static str, [&'a str; 5]) {
    of(org, "groupnames", name.as_str())
}

/// The account that the user signs in with, once they enrolled.
pub fn local_account_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "accounts", uid)
}

/// The newest code for it.
pub fn local_code_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "codes", uid)
}
