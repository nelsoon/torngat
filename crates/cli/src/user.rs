//! `torngat user`: an organization's local users, people whose account it keeps itself, with no identity
//! provider.
//!
//! The code for a passkey goes to a new file, and is never printed.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::Identity;
use uuid::Uuid;

use crate::Cli;
use crate::common::{answer, encode, list_all, parse, parse_name, print_json, show_list};
use crate::http::{ApiError, Client};
use crate::input::path_arg;
use crate::members::confirm;
use crate::nodes::made_secret;
use crate::output;

/// What stands in the provider's place for them.
const LOCAL: &str = "local";

/// `USER --org ORG`.
#[derive(Args, Debug)]
pub(crate) struct One {
    /// The user's name, which they sign in with
    #[arg(value_parser = parse_name)]
    name: Name,
    /// Their organization
    #[arg(long, value_parser = parse_name)]
    org: Name,
}

impl One {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.org), self.name)
    }

    async fn read(&self, c: &Client) -> Result<Value, String> {
        parse(&c.request("GET", &self.path(), None).await?)
    }

    /// The etag, for a change that is made on the user as they are now.
    async fn etag(&self, c: &Client) -> Result<String, String> {
        let user = self.read(c).await?;
        let etag = user["metadata"]["etag"].as_str();
        Ok(etag.ok_or("the answer is not a user")?.to_owned())
    }

    /// Does `act`, `:disable` for one, and prints the user after it.
    async fn does(&self, c: &Client, act: &str, body: &Value) -> Result<(), String> {
        let path = format!("{}:{act}", self.path());
        let body = body.to_string().into_bytes();
        answer(&c.request("POST", &path, Some(body)).await?);
        Ok(())
    }
}

/// Where the code for a passkey goes, and how long it can be used.
#[derive(Args, Debug)]
pub(crate) struct Code {
    /// The new file to write the code to
    #[arg(long, value_name = "FILE", value_parser = path_arg())]
    out: PathBuf,
    /// How long the code can be used, in seconds: 60 to 604800, a day if not given
    #[arg(long, value_name = "SECONDS")]
    ttl_seconds: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum UserCmd {
    /// The local users of an organization
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Make a user, and the code with which they make their first passkey on the sign-in page. They have no
    /// role at first
    Create {
        #[command(flatten)]
        one: One,
        /// A name for people to read
        #[arg(long, default_value = "")]
        display_name: String,
        #[command(flatten)]
        code: Code,
    },
    /// Change the name for people to read
    Update {
        #[command(flatten)]
        one: One,
        /// Empty clears it
        #[arg(long)]
        display_name: String,
    },
    /// Give the user another name to sign in with. They stay who they are: their roles, passkeys and sessions stay
    Rename {
        #[command(flatten)]
        one: One,
        #[arg(value_parser = parse_name)]
        new_name: Name,
    },
    /// Keep the user out from now on: their sessions end, and a code that was not used is gone
    Disable {
        #[command(flatten)]
        one: One,
        /// Also when it is you, or nobody else has the role `admin` on the organization
        #[arg(long)]
        acknowledge_lock_out: bool,
    },
    /// Let a disabled user sign in again, with every passkey that they had
    Enable(One),
    /// For who lost every passkey: none of them signs in from now on, their sessions end, and a new code makes
    /// one new passkey. For another `admin`, with the emergency account only. Asks you to type the user's name
    Reset {
        #[command(flatten)]
        one: One,
        #[command(flatten)]
        code: Code,
        /// Also when it is you, or nobody else has the role `admin` on the organization
        #[arg(long)]
        acknowledge_lock_out: bool,
        /// Confirm without a terminal: the user's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Take a passkey away from the user, and end their sessions. The last one stays: disable or reset
    /// them for that
    RemovePasskey {
        #[command(flatten)]
        one: One,
        /// The passkey's name, as `torngat user get` shows it
        passkey: String,
    },
    /// End every session of the user. They can sign in again
    RevokeSessions(One),
    /// Delete a disabled user whom no role, deny rule or eligibility names. One made later under the name is
    /// somebody else. Asks you to type the user's name
    Delete {
        #[command(flatten)]
        one: One,
        /// Confirm without a terminal: the user's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/users")
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &UserCmd) -> Result<(), String> {
    match cmd {
        UserCmd::List { org } => show_list(c, cli, &collection(org), &output::USERS).await,
        UserCmd::Get(one) => {
            print_json(&one.read(c).await?);
            Ok(())
        }
        UserCmd::Create {
            one,
            display_name,
            code,
        } => {
            let path = format!("{}?user_id={}", collection(&one.org), one.name);
            let mut body = json!({"spec": {"display_name": display_name}});
            let made = with_code(c, one, code, &path, &mut body).await;
            Ok(made.inspect_err(|e| {
                if may_be_made(e) {
                    eprintln!(
                        "The user may be there already, with a code that is lost. Look with `torngat user \
                         get {name} --org {org}`; `torngat user reset {name} --org {org} --out FILE` makes \
                         another code.",
                        name = one.name,
                        org = one.org
                    );
                }
            })?)
        }
        UserCmd::Update { one, display_name } => {
            let body = json!({"spec": {"display_name": display_name}});
            let body = body.to_string().into_bytes();
            answer(&c.request("PATCH", &one.path(), Some(body)).await?);
            Ok(())
        }
        UserCmd::Rename { one, new_name } => {
            let body = json!({"name": new_name, "etag": one.etag(c).await?});
            one.does(c, "rename", &body).await
        }
        UserCmd::Disable {
            one,
            acknowledge_lock_out,
        } => {
            let body = json!({"acknowledge_lock_out": acknowledge_lock_out});
            one.does(c, "disable", &body).await
        }
        UserCmd::Enable(one) => {
            let body = json!({"etag": one.etag(c).await?});
            one.does(c, "enable", &body).await
        }
        UserCmd::Reset {
            one,
            code,
            acknowledge_lock_out,
            confirm: confirmed,
        } => {
            eprintln!(
                "Every passkey of {} stops for good, and their sessions end. They sign in again once the new \
                 code is used.",
                one.name
            );
            confirm(("user", &one.name), confirmed.as_ref())?;
            let path = format!("{}:resetPasskeys", one.path());
            let mut body = json!({"acknowledge_lock_out": acknowledge_lock_out});
            let made = with_code(c, one, code, &path, &mut body).await;
            Ok(made.inspect_err(|e| {
                if may_be_made(e) {
                    eprintln!(
                        "The passkeys may be stopped already, by a code that is lost: run this again for \
                         another code."
                    );
                }
            })?)
        }
        UserCmd::RemovePasskey { one, passkey } => {
            one.does(c, "removePasskey", &json!({"name": passkey}))
                .await
        }
        UserCmd::RevokeSessions(one) => one.does(c, "revokeSessions", &json!({})).await,
        UserCmd::Delete {
            one,
            confirm: confirmed,
        } => {
            // So that another user made under the name meanwhile stays.
            let etag = encode(&one.etag(c).await?);
            eprintln!("Deleting the user {} cannot be undone.", one.name);
            confirm(("user", &one.name), confirmed.as_ref())?;
            let path = format!("{}?etag={etag}", one.path());
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
    }
}

/// Whether a change that failed so may have been made, with a code that nobody has.
fn may_be_made(e: &ApiError) -> bool {
    e.is_unknown() || e.status == 200 || e.status >= 500
}

/// Sends `body`, whose answer has a user and their code: writes the code to its file, and prints the user.
async fn with_code(
    c: &Client,
    one: &One,
    Code { out, ttl_seconds }: &Code,
    path: &str,
    body: &mut Value,
) -> Result<(), ApiError> {
    if let Some(seconds) = ttl_seconds {
        body["code_ttl_seconds"] = json!(seconds);
    }
    let made = made_secret(c, path, "code", Path::new(out), body).await?;
    print_json(&made["user"]);
    let until = made.pointer("/user/status/code_expire_time");
    eprintln!(
        "Code for {name} of {org} written to the file given to --out (used once, expires {until}). Whoever has \
         it signs in as {name}: hand it over in person or by a way that only they read.",
        name = one.name,
        org = one.org,
        until = until.and_then(Value::as_str).unwrap_or("?"),
    );
    Ok(())
}

/// Whether `who` is a local user of the organization itself.
fn is_local(who: &Identity) -> bool {
    who.organization.is_none() && who.provider.as_str() == LOCAL
}

/// Puts the uid of the local user of `org` whom `who` names by their name in its place: what names a user
/// has the uid. A text that is a uid is one, whoever has it as their name.
pub(crate) async fn by_uid(
    c: &Client,
    org: Option<&Name>,
    who: &mut Identity,
) -> Result<(), String> {
    let is_uid = Uuid::parse_str(&who.id).is_ok_and(|uid| uid.to_string() == who.id);
    if !is_local(who) || is_uid {
        return Ok(());
    }
    let name = Name::new(&who.id)
        .map_err(|_| "local/ takes the name or the uid of a local user of the organization")?;
    let org = org.ok_or("no organization is named")?.clone();
    let one = One { name, org };
    let user = one.read(c).await.map_err(|e| {
        format!(
            "{e}. The local user was looked for by their name; local/UID names them without that"
        )
    })?;
    let uid = user["metadata"]["uid"].as_str();
    who.id = uid
        .ok_or("what is stored of this user cannot be read, so nothing can name them")?
        .to_owned();
    Ok(())
}

/// Warns when one of `these`, who can have the role `admin` on `org` now, has no passkey that signs in: whoever
/// uses the code for theirs is administrator. Never a refusal, and nothing is said to who may not list users.
pub(crate) async fn warn_of_codes(c: &Client, org: &Name, these: &[&Identity]) {
    if !these.iter().any(|who| is_local(who)) {
        return;
    }
    let Ok(users) = list_all(c, &collection(org)).await else {
        return;
    };
    for name in with_a_code(&users, these) {
        eprintln!(
            "warning: {name} has no passkey that signs in: whoever has the code made for {name} becomes \
             administrator of {org}. If somebody else can have it, `torngat user disable {name} --org {org}` \
             ends the code"
        );
    }
}

/// The names of those of `these` who sign in only once a code of theirs is used.
fn with_a_code(users: &[Value], these: &[&Identity]) -> Vec<String> {
    let waits = users.iter().filter(|user| {
        let is_theirs =
            |who: &&Identity| is_local(who) && user["metadata"]["uid"] == who.id.as_str();
        let state = user["status"]["state"].as_str();
        matches!(state, Some("invited" | "reset")) && these.iter().any(is_theirs)
    });
    let names = waits.map(|user| output::one_line(&output::field(user, "/metadata/name")));
    names.collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Of the users named alone, and those of the organization itself.
    #[test]
    fn who_has_only_a_code_is_found() {
        let user = |name: &str, state: &str| json!({"metadata": {"name": name, "uid": format!("uid-{name}")}, "status": {"state": state}});
        let who = |provider: &str, name: &str| Identity {
            organization: None,
            organization_uid: None,
            provider: Name::new(provider).unwrap(),
            provider_uid: None,
            id: format!("uid-{name}"),
        };
        let users = [
            user("invited", "invited"),
            user("reset", "reset"),
            user("active", "active"),
            user("disabled", "disabled"),
            user("damaged", "unreadable"),
            user("other", "invited"),
        ];
        let these = ["reset", "invited", "active", "disabled", "damaged"].map(|n| who(LOCAL, n));
        let elsewhere = who("corp", "other");
        let guest = Identity {
            organization: Some(Name::new("partner").unwrap()),
            ..who(LOCAL, "other")
        };
        let these: Vec<_> = these.iter().chain([&elsewhere, &guest]).collect();
        assert_eq!(with_a_code(&users, &these), ["invited", "reset"]);
    }
}
