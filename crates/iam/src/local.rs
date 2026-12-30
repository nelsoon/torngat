//! Where an organization's local users are stored (#557). What the records say is of `torngat-accounts`.
//!
//! The customers' API writes all of them. A user, their account and their code are under the user's uid, in
//! the form that a uid has everywhere else (36 characters, lowercase), and never move. The place of a name
//! has the uid.

use torngat_api::Name;

/// What stands for the provider in the name of an organization's local user, who has none
/// (`user:orgs/acme/local/"<uid>"`). No provider of an organization gets this name, so that whoever one
/// vouches for is never taken for a local user.
pub const LOCAL_PROVIDER: &str = "local";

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

/// The account that the user signs in with, once they enrolled.
pub fn local_account_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "accounts", uid)
}

/// The newest code for it.
pub fn local_code_path<'a>(org: &'a Name, uid: &'a str) -> (&'static str, [&'a str; 5]) {
    of(org, "codes", uid)
}
