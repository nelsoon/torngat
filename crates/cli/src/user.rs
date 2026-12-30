//! `torngat user`: an organization's local users, people whose account it keeps itself, with no identity
//! provider.
//!
//! The code for a passkey goes to a new file, and is never printed.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::Identity;
use uuid::Uuid;

use crate::Cli;
use crate::common::{
    answer, encode, list_all, org_and_project, parse, parse_name, print_json, show_list,
};
use crate::http::{ApiError, Client};
use crate::input::path_arg;
use crate::members::confirm;
use crate::nodes::made_secret;
use crate::output;

/// What stands in the provider's place for them, and for their groups.
pub(crate) const LOCAL: &str = "local";

/// `ORG/USER`.
#[derive(Debug, Clone)]
pub(crate) struct UserName {
    org: Name,
    user: Name,
}

impl std::fmt::Display for UserName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.org, self.user)
    }
}

fn parse_user(s: &str) -> Result<UserName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, user) = org_and_project(s).ok_or("ORG/USER, with valid names")?;
    Ok(UserName { org, user })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/USER, with the name that the user signs in with
    #[arg(value_parser = parse_user)]
    name: UserName,
}

impl UserName {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.org), self.user)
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
    ResetPasskeys {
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
    /// Take a passkey away from the user, and end their sessions. The last one stays: `disable` or
    /// `reset-passkeys` is for that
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

pub(crate) fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/users")
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &UserCmd) -> Result<(), String> {
    match cmd {
        UserCmd::List { org } => show_list(c, cli, &collection(org), &output::USERS).await,
        UserCmd::Get(One { name }) => {
            print_json(&name.read(c).await?);
            Ok(())
        }
        UserCmd::Create {
            one: One { name },
            display_name,
            code,
        } => {
            let path = format!("{}?user_id={}", collection(&name.org), name.user);
            let body = json!({"spec": {"display_name": display_name}});
            let made = code.made(c, &path, body).await.inspect_err(|e| {
                if e.may_be_made() {
                    eprintln!(
                        "The user may be there already, with a code that is lost. Look with `torngat user \
                         get {name}`; `torngat user reset-passkeys {name} --out FILE` makes another code."
                    );
                }
            })?;
            show_with_code(name, &made);
            Ok(())
        }
        UserCmd::Update {
            one: One { name },
            display_name,
        } => {
            let body = json!({"spec": {"display_name": display_name}});
            let body = body.to_string().into_bytes();
            answer(&c.request("PATCH", &name.path(), Some(body)).await?);
            Ok(())
        }
        UserCmd::Rename {
            one: One { name },
            new_name,
        } => {
            let body = json!({"name": new_name, "etag": name.etag(c).await?});
            name.does(c, "rename", &body).await
        }
        UserCmd::Disable {
            one: One { name },
            acknowledge_lock_out,
        } => {
            let body = json!({"acknowledge_lock_out": acknowledge_lock_out});
            name.does(c, "disable", &body).await
        }
        UserCmd::Enable(One { name }) => {
            let body = json!({"etag": name.etag(c).await?});
            name.does(c, "enable", &body).await
        }
        UserCmd::ResetPasskeys {
            one: One { name },
            code,
            acknowledge_lock_out,
            confirm: confirmed,
        } => {
            let user = name.read(c).await?;
            let who = who_is(&user);
            eprintln!(
                "Every passkey of {name}, {who}, stops for good, and their sessions end. They sign in again \
                 once the new code is used."
            );
            confirm(("user", &name.user), confirmed.as_ref())?;
            let path = format!("{}:resetPasskeys", name.path());
            let body = json!({"acknowledge_lock_out": acknowledge_lock_out});
            let made = code.made(c, &path, body).await.inspect_err(|e| {
                if e.may_be_made() {
                    eprintln!(
                        "The passkeys may be stopped already, by a code that is lost: run this again for \
                         another code."
                    );
                }
            })?;
            // The API resets whoever has the name by then.
            if made["user"]["metadata"]["uid"] != user["metadata"]["uid"] {
                return Err(code.is_another_s(name, (&who, &who_is(&made["user"]))));
            }
            show_with_code(name, &made);
            Ok(())
        }
        UserCmd::RemovePasskey {
            one: One { name },
            passkey,
        } => {
            let body = json!({"name": passkey});
            name.does(c, "removePasskey", &body).await
        }
        UserCmd::RevokeSessions(One { name }) => name.does(c, "revokeSessions", &json!({})).await,
        UserCmd::Delete {
            one: One { name },
            confirm: confirmed,
        } => {
            // So that another user made under the name meanwhile stays.
            let etag = encode(&name.etag(c).await?);
            eprintln!("Deleting the user {name} cannot be undone.");
            confirm(("user", &name.user), confirmed.as_ref())?;
            let path = format!("{}?etag={etag}", name.path());
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
    }
}

/// Who `user` is beside their name, which can be another's later: the uid, and the name for people to read.
fn who_is(user: &Value) -> String {
    let uid = output::one_line(&output::field(user, "/metadata/uid"));
    match user["spec"]["display_name"].as_str() {
        None | Some("") => format!("uid {uid}"),
        Some(display) => format!("uid {uid} ({})", output::one_line(display)),
    }
}

impl Code {
    /// Sends `body` to `path`, whose answer has a user and their code, and writes the code to its file: the rest
    /// of the answer.
    async fn made(&self, c: &Client, path: &str, mut body: Value) -> Result<Value, ApiError> {
        if let Some(seconds) = self.ttl_seconds {
            body["code_ttl_seconds"] = json!(seconds);
        }
        made_secret(c, path, "code", &self.out, &body).await
    }

    /// The code made is of another user, who got the `name` meanwhile, and not of the one `meant`: nobody gets
    /// it. What happened, and what to do.
    fn is_another_s(&self, name: &UserName, (meant, other): (&str, &str)) -> String {
        let code = match std::fs::remove_file(&self.out) {
            Ok(()) => "Their new code is deleted",
            Err(_) => "Their new code is in the file given to --out: delete it",
        };
        format!(
            "{name} is another user since you were asked: the passkeys of {other} were stopped, not those of \
             {meant}. {code}. Tell them, and make a code for them with `torngat user reset-passkeys {name} \
             --out FILE`. `torngat user list --org {}` shows the name that the one you meant has now",
            name.org
        )
    }
}

/// Prints the user whom `made` has, and says that their code is in its file.
fn show_with_code(name: &UserName, made: &Value) {
    print_json(&made["user"]);
    let until = made.pointer("/user/status/code_expire_time");
    eprintln!(
        "Code for {name} written to the file given to --out (used once, expires {until}). Whoever has it \
         signs in as {user}: hand it over in person or by a way that only they read.",
        user = name.user,
        until = until.and_then(Value::as_str).unwrap_or("?"),
    );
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
    let hint = "The local user was looked for by their name; local/UID names them without that";
    by_uid_in(c, org.map(collection), who, hint).await
}

/// [`by_uid`], of what has its names in the collection `of` of an organization: its users, or their groups.
/// `hint`: what is said when it is not found.
pub(crate) async fn by_uid_in(
    c: &Client,
    of: Option<String>,
    who: &mut Identity,
    hint: &str,
) -> Result<(), String> {
    let is_uid = Uuid::parse_str(&who.id).is_ok_and(|uid| uid.to_string() == who.id);
    if !is_local(who) || is_uid {
        return Ok(());
    }
    let name = Name::new(&who.id).map_err(
        |_| "local/ takes the name or the uid of a local user, or of a group of them, of the organization",
    )?;
    let of = of.ok_or("no organization is named")?;
    let found = c.request("GET", &format!("{of}/{name}"), None).await;
    let found = parse(&found.map_err(|e| format!("{e}. {hint}"))?)?;
    let uid = found["metadata"]["uid"].as_str();
    who.id = uid
        .ok_or("what is stored under this name cannot be read, so nothing can name it")?
        .to_owned();
    Ok(())
}

/// Somebody who is about to get a power over an organization, and what it is: whoever has a code for their
/// passkey `becomes administrator` of it, for one.
pub(crate) type Gets<'a> = (&'a Identity, &'static str);

/// Warns when a code of one of `these`, users and groups who are to get the role `admin` on `org` or a way to it by
/// `what`, can still be used: whoever has it gets that. A group stands for who is in it. Said before it is given,
/// so that no lost answer keeps it back. Never a refusal.
pub(crate) async fn warn_of_codes(c: &Client, org: &Name, what: &str, these: &[Gets<'_>]) {
    if !these.iter().any(|(who, _)| is_local(who)) {
        return;
    }
    let users = match list_all(c, &collection(org)).await {
        Ok(users) => users,
        Err(e) => {
            eprintln!(
                "warning: it could not be checked whether a code for a passkey of a local user can still be \
                 used, by whoever has it: {}",
                output::one_line(&e)
            );
            return;
        }
    };
    for (name, gets) in with_a_code(&users, these) {
        say_of_code((org, &name), what, gets);
    }
}

/// The warning of [`warn_of_codes`], of the user `name` of `org`.
pub(crate) fn say_of_code((org, name): (&Name, &str), what: &str, gets: &str) {
    eprintln!(
        "warning: a code for a passkey of {name} can still be used: whoever has it {gets} of {org}. If \
         somebody else can have it, take the {what} away first, then run `torngat user reset-passkeys \
         {org}/{name} --out FILE`: with the {what}, only the emergency account can make their next code"
    );
}

/// The names of those of `these`, and of who is in a group that is one, for whom a code can still be used, each
/// with the first power that they get.
fn with_a_code(users: &[Value], these: &[Gets<'_>]) -> Vec<(String, &'static str)> {
    let waits = users.iter().filter_map(|user| {
        user["status"]["code_expire_time"].as_str()?;
        // No user has the uid of a group.
        let groups = user["status"]["groups"].as_array().into_iter().flatten();
        let uids: Vec<&Value> = groups.chain([&user["metadata"]["uid"]]).collect();
        let is_theirs =
            |(who, _): &&Gets<'_>| is_local(who) && uids.iter().any(|uid| **uid == who.id.as_str());
        let (_, gets) = these.iter().find(is_theirs)?;
        Some((
            output::one_line(&output::field(user, "/metadata/name")),
            *gets,
        ))
    });
    waits.collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Of the users named alone, and those of the organization itself: whoever has a code that can still be used,
    /// whatever their state.
    #[test]
    fn who_has_a_code_that_can_be_used_is_found() {
        let user = |name: &str, state: &str| {
            let mut user = json!({"metadata": {"name": name, "uid": format!("uid-{name}")},
                "status": {"state": state}});
            if !name.ends_with("-late") {
                user["status"]["code_expire_time"] = json!("2026-12-31T00:00:00Z");
            }
            user
        };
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
            user("disabled", "disabled"),
            user("invited-late", "invited"),
            user("active-late", "active"),
            user("disabled-late", "disabled"),
            user("other", "invited"),
        ];
        let named = ["disabled", "reset", "invited"].map(|n| who(LOCAL, n));
        let late = ["invited-late", "active-late", "disabled-late"].map(|n| who(LOCAL, n));
        let elsewhere = who("corp", "other");
        let guest = Identity {
            organization: Some(Name::new("partner").unwrap()),
            ..who(LOCAL, "other")
        };
        let others = late.iter().chain([&elsewhere, &guest]);
        let mut these: Vec<Gets<'_>> = named.iter().map(|who| (who, "asks")).collect();
        these.extend(others.map(|who| (who, "asks")));
        // Who is named twice is told of once.
        these.push((&named[0], "approves"));
        these[1].1 = "approves";
        let found = [
            ("invited", "asks"),
            ("reset", "approves"),
            ("disabled", "asks"),
        ];
        assert_eq!(
            with_a_code(&users, &these),
            found.map(|(n, gets)| (n.to_owned(), gets))
        );

        // Who is in a group that gets it, once, also when they are named beside it.
        let mut users = users;
        for of in [0, 2, 4] {
            users[of]["status"]["groups"] = json!(["uid-dev", "uid-ops"]);
        }
        users[1]["status"]["groups"] = json!(["uid-dev"]);
        let ops = who(LOCAL, "ops");
        let found = [("invited", "asks"), ("disabled", "approves")];
        assert_eq!(
            with_a_code(&users, &[(&named[0], "approves"), (&ops, "asks")]),
            found.map(|(n, gets)| (n.to_owned(), gets))
        );
        let groups = [who("corp", "ops"), who(LOCAL, "none")];
        let groups = groups.each_ref().map(|who| (who, "asks"));
        assert_eq!(with_a_code(&users, &groups), []);
    }
}
