//! `torngat group`: groups of an organization's local users.

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::Identity;

use crate::Cli;
use crate::access::ADMIN;
use crate::common::{answer, encode, list_all, org_and_project, parse, parse_name, show_list};
use crate::http::Client;
use crate::members::confirm;
use crate::output;
use crate::user::{self, LOCAL};

/// `ORG/GROUP`.
#[derive(Debug, Clone)]
pub(crate) struct GroupName {
    org: Name,
    group: Name,
}

impl std::fmt::Display for GroupName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.org, self.group)
    }
}

fn parse_group(s: &str) -> Result<GroupName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, group) = org_and_project(s).ok_or("ORG/GROUP, with valid names")?;
    Ok(GroupName { org, group })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/GROUP
    #[arg(value_parser = parse_group)]
    name: GroupName,
}

impl GroupName {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.org), self.group)
    }

    async fn read(&self, c: &Client) -> Result<Value, String> {
        parse(&c.request("GET", &self.path(), None).await?)
    }

    /// The etag, for a change that is made on the group as it is now.
    async fn etag(&self, c: &Client) -> Result<String, String> {
        let group = self.read(c).await?;
        let etag = group["metadata"]["etag"].as_str();
        Ok(etag.ok_or("the answer is not a group")?.to_owned())
    }

    /// Does `act`, `:addMember` for one, and prints the group after it.
    async fn does(&self, c: &Client, act: &str, body: &Value) -> Result<(), String> {
        let path = format!("{}:{act}", self.path());
        let body = body.to_string().into_bytes();
        answer(&c.request("POST", &path, Some(body)).await?);
        Ok(())
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum GroupCmd {
    /// The groups of local users of an organization
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    /// One group, with how many users are in it
    Get(One),
    /// Create a group, with nobody in it and no role
    Create {
        #[command(flatten)]
        one: One,
        /// A name for people to read
        #[arg(long, default_value = "")]
        display_name: String,
    },
    /// Change the name for people to read
    Update {
        #[command(flatten)]
        one: One,
        /// Empty clears it
        #[arg(long)]
        display_name: String,
    },
    /// Give the group another name. It stays the same group: its roles and its members stay
    Rename {
        #[command(flatten)]
        one: One,
        #[arg(value_parser = parse_name)]
        new_name: Name,
    },
    /// Delete a group that has no members and that no role, deny rule or eligibility names. One made later under
    /// the name is another. Asks you to type the group's name
    Delete {
        #[command(flatten)]
        one: One,
        /// Confirm without a terminal: the group's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Who is in a group
    ListMembers(One),
    /// Put a local user into a group: they get all that the group has, and are signed out
    AddMember {
        #[command(flatten)]
        one: One,
        /// The user's name
        #[arg(value_parser = parse_name)]
        user: Name,
    },
    /// Take a local user out of a group: they lose what the group has, and are signed out
    RemoveMember {
        #[command(flatten)]
        one: One,
        /// The user's name
        #[arg(value_parser = parse_name)]
        user: Name,
        /// Also when nobody is left then who has the role `admin` on the organization
        #[arg(long)]
        acknowledge_lock_out: bool,
    },
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/groups")
}

/// [`user::by_uid`], of a group of local users.
pub(crate) async fn by_uid(
    c: &Client,
    org: Option<&Name>,
    who: &mut Identity,
) -> Result<(), String> {
    let hint =
        "The group of local users was looked for by its name; local/UID names it without that";
    user::by_uid_in(c, org.map(collection), who, hint).await
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &GroupCmd) -> Result<(), String> {
    match cmd {
        GroupCmd::List { org } => show_list(c, cli, &collection(org), &output::GROUPS).await,
        GroupCmd::Get(One { name }) => {
            answer(&c.request("GET", &name.path(), None).await?);
            Ok(())
        }
        GroupCmd::Create {
            one: One { name },
            display_name,
        } => {
            let path = format!("{}?group_id={}", collection(&name.org), name.group);
            let body = json!({"spec": {"display_name": display_name}});
            let body = body.to_string().into_bytes();
            answer(&c.request("POST", &path, Some(body)).await?);
            Ok(())
        }
        GroupCmd::Update {
            one: One { name },
            display_name,
        } => {
            let body = json!({"spec": {"display_name": display_name}});
            let body = body.to_string().into_bytes();
            answer(&c.request("PATCH", &name.path(), Some(body)).await?);
            Ok(())
        }
        GroupCmd::Rename {
            one: One { name },
            new_name,
        } => {
            let body = json!({"name": new_name, "etag": name.etag(c).await?});
            name.does(c, "rename", &body).await
        }
        GroupCmd::Delete {
            one: One { name },
            confirm: confirmed,
        } => {
            // So that another group made under the name meanwhile stays.
            let etag = encode(&name.etag(c).await?);
            eprintln!("Deleting the group {name} cannot be undone.");
            confirm(("group", &name.group), confirmed.as_ref())?;
            let path = format!("{}?etag={etag}", name.path());
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
        GroupCmd::ListMembers(One { name }) => {
            let path = format!("{}/members", name.path());
            show_list(c, cli, &path, &output::GROUP_MEMBERS).await
        }
        GroupCmd::AddMember {
            one: One { name },
            user,
        } => {
            if let Err(e) = warn_of_code(c, name, user).await {
                eprintln!(
                    "warning: it could not be checked whether {name} makes administrators and a code for a \
                     passkey of {user} can still be used, by whoever has it: {}",
                    output::one_line(&e)
                );
            }
            name.does(c, "addMember", &json!({"user": user})).await
        }
        GroupCmd::RemoveMember {
            one: One { name },
            user,
            acknowledge_lock_out,
        } => {
            let body = json!({"user": user, "acknowledge_lock_out": acknowledge_lock_out});
            name.does(c, "removeMember", &body).await
        }
    }
}

/// Warns when a code of `user` can still be used and `group` has the role `admin` on its organization, or a way
/// to it. Said before they are put into the group, and never a refusal.
async fn warn_of_code(c: &Client, group: &GroupName, user: &Name) -> Result<(), String> {
    let path = format!("{}/{user}", user::collection(&group.org));
    let read = parse(&c.request("GET", &path, None).await?)?;
    if read["status"]["code_expire_time"].is_null() {
        return Ok(());
    }
    let read = group.read(c).await?;
    let uid = &read["metadata"]["uid"];
    if !uid.is_string() {
        return Err("what is stored of the group cannot be read".into());
    }
    let org = format!("/v1/orgs/{}", group.org);
    let mut gets = by_role(&list_all(c, &format!("{org}/roleBindings")).await?, uid);
    if gets.is_none() {
        let eligibilities = list_all(c, &format!("{org}/eligibilities")).await?;
        gets = by_eligibility(&eligibilities, uid);
    }
    if let Some(gets) = gets {
        user::say_of_code((&group.org, user.as_str()), "membership", gets);
    }
    Ok(())
}

/// Whether `spec`, of a role binding or an eligibility, is for the role `admin` that every organization has.
fn is_for_admin(spec: &Value) -> bool {
    spec["role"] == ADMIN && spec["role_owner"].is_null()
}

/// Whether `who` is the organization's own group of local users that has `uid`.
fn is_group(who: &Value, uid: &Value) -> bool {
    who["kind"] == "group"
        && who["provider"] == LOCAL
        && who["organization"].is_null()
        && who["id"] == *uid
}

/// What the role bindings of an organization make of who is in the group `uid`: under a condition too.
fn by_role(bindings: &[Value], uid: &Value) -> Option<&'static str> {
    let mut specs = bindings.iter().map(|b| &b["spec"]);
    let has = specs.any(|spec| is_for_admin(spec) && is_group(&spec["principal"], uid));
    has.then_some("becomes administrator")
}

/// What the eligibilities of an organization, those on its folders and projects among them, let who is in the
/// group `uid` do: the first that is for the organization itself.
fn by_eligibility(eligibilities: &[Value], uid: &Value) -> Option<&'static str> {
    let on_it =
        |e: &&Value| e["metadata"]["node"]["kind"] == "organization" && is_for_admin(&e["spec"]);
    eligibilities.iter().filter(on_it).find_map(|e| {
        let spec = &e["spec"];
        let mut approvers = spec["approvers"].as_array().into_iter().flatten();
        if is_group(&spec["principal"], uid) {
            Some("can become administrator")
        } else {
            let approves = approvers.any(|who| is_group(who, uid));
            approves.then_some("can make somebody administrator")
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Only the role `admin` of every organization, on the organization itself, given to that group.
    #[test]
    fn what_a_group_leads_to_is_found() {
        let uid = json!("g1");
        let who = |id: &str| json!({"kind": "group", "provider": "local", "id": id});
        let given =
            |role: &str, principal: Value| json!({"spec": {"role": role, "principal": principal}});
        let has = |b: &Value| by_role(std::slice::from_ref(b), &uid);
        assert_eq!(
            has(&given("admin", who("g1"))),
            Some("becomes administrator")
        );
        let mut own = given("admin", who("g1"));
        own["spec"]["role_owner"] = json!("organization");
        let mut user = who("g1");
        user["kind"] = json!("user");
        let mut corp = who("g1");
        corp["provider"] = json!("corp");
        let mut guest = who("g1");
        guest["organization"] = json!("partner");
        for other in [
            own,
            given("viewer", who("g1")),
            given("admin", who("g2")),
            given("admin", user),
            given("admin", corp),
            given("admin", guest),
        ] {
            assert_eq!(has(&other), None, "{other}");
        }

        let may = |kind: &str, asks: &str, approves: &str| {
            json!({"metadata": {"node": {"kind": kind, "org": "acme"}},
                "spec": {"role": "admin", "principal": who(asks), "approvers": [who("g3"), who(approves)]}})
        };
        let lets = |all: &[Value]| by_eligibility(all, &uid);
        let others = [may("project", "g1", "g1"), may("organization", "g2", "g2")];
        assert_eq!(lets(&others), None);
        let [on_project, of_another] = others;
        let asks = may("organization", "g1", "g2");
        assert_eq!(
            lets(&[on_project, of_another, asks]),
            Some("can become administrator")
        );
        assert_eq!(
            lets(&[may("organization", "g2", "g1")]),
            Some("can make somebody administrator")
        );
    }
}
