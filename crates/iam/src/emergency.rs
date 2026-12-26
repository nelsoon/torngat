//! Where an organization's emergency account is stored (#557). What the records say is of
//! `torngat-accounts`, which does not know what an account is for.

use torngat_api::Name;

/// The account, from the keyspace on. Its last uses are below it ([`emergency_use_path`]). The API that
/// serves the sign-ins writes them.
pub fn emergency_account_path(org: &Name) -> (&'static str, [&str; 5]) {
    of(org, "account")
}

/// Its one session. Not among those of the organization's people: it is not counted, and ends by the
/// delete of a key that is known.
pub fn emergency_session_path(org: &Name) -> (&'static str, [&str; 5]) {
    of(org, "session")
}

fn of<'a>(org: &'a Name, what: &'a str) -> (&'static str, [&'a str; 5]) {
    ("iam", ["orgs", org.as_str(), "local", "emergency", what])
}

/// One of its last uses, by its place (`torngat_accounts::Use::place`).
pub fn emergency_use_path<'a>(
    org: &'a Name,
    (of, place): (&'a str, &'a str),
) -> (&'static str, [&'a str; 6]) {
    let org = org.as_str();
    ("iam", ["orgs", org, "local", "emergency", of, place])
}

/// The newest code for it. Not below `iam/orgs`, all of which the customers' API may write: this
/// one it may only read (owner's decision Q799 b).
pub fn emergency_code_path(org: &Name) -> (&'static str, [&str; 3]) {
    ("iam", ["emergency", "orgs", org.as_str()])
}
