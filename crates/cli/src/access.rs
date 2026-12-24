//! `torngat access` and `torngat role`: who has which role on an organization or a project, and
//! what the roles hold.

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::{Identity, Principal, RoleBindingError, RoleName};

use crate::Cli;
use crate::common::{
    answer, encode, list_all, parse, parse_name, print_json, project_path, show_items, show_list,
};
use crate::http::Client;
use crate::members::confirm;
use crate::output;

/// Where a role counts. For a project, `--project` (or `TORNGAT_PROJECT`).
#[derive(Args, Debug)]
pub(crate) struct On {
    /// The organization itself, and so every project in it. For one project: --project
    #[arg(long, value_parser = parse_name)]
    org: Option<Name>,
}

impl On {
    /// The path of the organization or the project. Both on the command line are refused; a project
    /// of the environment gives way.
    fn path(&self, cli: &Cli) -> Result<String, String> {
        let Some(org) = &self.org else {
            return project_path(cli.project.as_deref())
                .map_err(|e| format!("{e}, or --org ORG for the organization itself"));
        };
        if cli.project_typed {
            return Err("give --org or --project, not both".into());
        }
        Ok(format!("/v1/orgs/{org}"))
    }
}

/// `user:PROVIDER/ID` or `group:PROVIDER/ID`. The identifier is all that follows the first `/`: it
/// can hold anything.
fn parse_principal(s: &str) -> Result<Principal, &'static str> {
    const FORM: &str = "user:PROVIDER/ID or group:PROVIDER/ID";
    let (kind, who) = s.split_once(':').ok_or(FORM)?;
    let (provider, id) = who.split_once('/').ok_or(FORM)?;
    if id.is_empty() {
        return Err(FORM);
    }
    let who = Identity {
        provider: Name::new(provider).map_err(|_| FORM)?,
        provider_uid: None,
        id: id.into(),
    };
    match kind {
        "user" => Ok(Principal::User(who)),
        "group" => Ok(Principal::Group(who)),
        _ => Err(FORM),
    }
}

fn parse_role(s: &str) -> Result<RoleName, RoleBindingError> {
    RoleName::new(s)
}

#[derive(Subcommand, Debug)]
pub(crate) enum AccessCmd {
    /// Who has which role
    List {
        #[command(flatten)]
        on: On,
        /// For a project: those given on its organization too, which count in it
        #[arg(long)]
        inherited: bool,
    },
    /// Give a role to a user or a group. You can only give a role of which you hold everything
    Grant {
        /// A role, as `torngat role list` names it
        #[arg(value_parser = parse_role)]
        role: RoleName,
        /// user:PROVIDER/ID or group:PROVIDER/ID, with the identifier exactly as the identity
        /// provider gives it: never an e-mail address or a display name for a user
        #[arg(value_parser = parse_principal)]
        principal: Principal,
        #[command(flatten)]
        on: On,
        /// Confirm without a terminal, for a group of a provider that names groups by a name: the
        /// provider's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Take a role back
    Revoke {
        /// The ID that `torngat access list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: On,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum RoleCmd {
    /// The roles that can be given
    List,
    /// What a role holds
    #[command(visible_alias = "show")]
    Get {
        #[arg(value_parser = parse_role)]
        role: RoleName,
    },
}

/// How many role bindings make a user or a group administrator of the organization; `None` when the
/// server could not tell whether one of them counts.
fn administrators(bindings: &[Value]) -> Option<usize> {
    let is_one = |b: &&Value| {
        b["spec"]["role"] == "admin"
            && b["spec"]["role_owner"].is_null()
            && matches!(
                b["spec"]["principal"]["kind"].as_str(),
                Some("user" | "group")
            )
    };
    let applies = |b: &Value| b["status"]["applies"].as_bool();
    let counts: Option<Vec<_>> = bindings.iter().filter(is_one).map(applies).collect();
    Some(counts?.into_iter().filter(|counts| *counts).count())
}

/// Says when an organization can lose its last administrator with one sign-in. Never a refusal, and
/// nothing is said to who may not list its roles.
async fn warn_of_few(c: &Client, on: &On, roles: &str) {
    if on.org.is_none() {
        return;
    }
    let Ok(bindings) = list_all(c, roles).await else {
        return;
    };
    let has = match administrators(&bindings) {
        Some(0) => "no administrator who signs in: only",
        Some(1) => "one administrator; if that sign-in is lost, only",
        _ => return,
    };
    eprintln!("warning: this organization has {has} the platform's operator can restore access");
}

/// Asks before a role is given to a group that its provider names by a name.
async fn ask_of_group(
    c: &Client,
    path: &str,
    who: &Identity,
    confirmed: Option<&Name>,
) -> Result<(), String> {
    let org = path.split('/').nth(3).unwrap_or_default();
    let provider = format!("/v1/orgs/{org}/identityProviders/{}", who.provider);
    let provider = match c.request("GET", &provider, None).await {
        Ok(found) => parse(&found)?,
        Err(e) if e.status == 403 => {
            eprintln!("note: you may not see whether this provider names groups by a name");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    if provider["spec"]["groups_are_names"] != true {
        return Ok(());
    }
    eprintln!(
        "This provider names groups by name: a group deleted and made again under this name gets \
         this access."
    );
    confirm(("provider", &who.provider), confirmed)
}

pub(crate) async fn access(c: &Client, cli: &Cli, cmd: &AccessCmd) -> Result<(), String> {
    match cmd {
        AccessCmd::List { on, inherited } => {
            let path = on.path(cli)?;
            if !inherited {
                let path = format!("{path}/roleBindings");
                return show_list(c, cli, &path, &output::ROLE_BINDINGS).await;
            }
            let mut policy = parse(&c.request("GET", &format!("{path}/policy"), None).await?)?;
            if cli.output == Some(crate::Format::Json) {
                print_json(&policy);
                return Ok(());
            }
            let bindings = match policy["bindings"].take() {
                Value::Array(bindings) => bindings,
                _ => return Err("the answer has no role bindings".into()),
            };
            show_items(cli, bindings, &output::ROLE_BINDINGS);
            if policy["inherited_hidden"] == true {
                eprintln!(
                    "note: roles given on the organization are not shown: you may not list them"
                );
            }
            Ok(())
        }
        AccessCmd::Grant {
            role,
            principal,
            on,
            confirm,
        } => {
            let path = on.path(cli)?;
            if let Principal::Group(who) = principal {
                ask_of_group(c, &path, who, confirm.as_ref()).await?;
            }
            let roles = format!("{path}/roleBindings");
            let body = json!({"spec": {"role": role, "principal": principal}});
            let body = body.to_string().into_bytes();
            answer(&c.request("POST", &roles, Some(body)).await?);
            warn_of_few(c, on, &roles).await;
            Ok(())
        }
        AccessCmd::Revoke { id, on } => {
            let roles = format!("{}/roleBindings", on.path(cli)?);
            let path = format!("{roles}/{}", encode(id));
            answer(&c.request("DELETE", &path, None).await?);
            warn_of_few(c, on, &roles).await;
            Ok(())
        }
    }
}

pub(crate) async fn role(c: &Client, cli: &Cli, cmd: &RoleCmd) -> Result<(), String> {
    match cmd {
        RoleCmd::List => show_list(c, cli, "/v1/roles", &output::ACCESS_ROLES).await,
        RoleCmd::Get { role } => {
            let path = format!("/v1/roles/{role}");
            print_json(&parse(&c.request("GET", &path, None).await?)?);
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The identifier is all after the first `/`, byte for byte.
    #[test]
    fn who_is_given_a_role() {
        let ann = parse_principal("user:corp/a/b:c d").unwrap();
        let want = json!({"kind": "user", "provider": "corp", "id": "a/b:c d"});
        assert_eq!(json!(ann), want);
        let ops = parse_principal("group:corp//ops").unwrap();
        assert_eq!(
            json!(ops),
            json!({"kind": "group", "provider": "corp", "id": "/ops"})
        );
        for bad in [
            "ann",
            "corp/ann",
            "user:ann",
            "user:corp/",
            "user:/ann",
            "User:corp/a",
            "x:corp/a",
        ] {
            assert!(parse_principal(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn administrators_are_those_whose_role_counts() {
        let admin = |kind: &str, applies: bool| {
            json!({"spec": {"role": "admin", "principal": {"kind": kind}},
                   "status": {"applies": applies}})
        };
        let mut custom = admin("user", true);
        custom["spec"]["role_owner"] = json!("organization");
        let mut viewer = admin("user", true);
        viewer["spec"]["role"] = json!("viewer");
        let unreadable = json!({"metadata": {"uid": "x"}, "status": {"applies": false}});
        let others = [
            custom,
            viewer,
            unreadable,
            admin("user", false),
            admin("service_account", true),
        ];
        assert_eq!(administrators(&others), Some(0));
        let mut both = vec![admin("user", true), admin("group", true)];
        assert_eq!(administrators(&both), Some(2));
        // Whether it counts was not computed: nothing is known of how many there are.
        both[1]["status"] = json!({});
        assert_eq!(administrators(&both), None);
    }
}
