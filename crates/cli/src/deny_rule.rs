//! `torngat deny-rule`: what nobody may do in an organization, whatever their roles give.
//!
//! A rule is always named with its organization, `ORG/RULE`, and what a new one is on is said on the
//! command line: a variable set for something else chooses neither.

use std::collections::BTreeSet;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::deny::{
    CreateDenyRuleRequest, DenyPrincipal, ExternalOrganization, MAX_DENY_RULES_PER_ORGANIZATION,
    NewDenyRuleSpec, PermissionSet,
};
use torngat_api::iam::{Node, Principal};

use crate::Cli;
use crate::access::{Under, names_groups_by_name, parse_permission, parse_principal};
use crate::common::{answer, list_all, org_and_project, parse, parse_name, print_json, show_items};
use crate::http::Client;
use crate::output;
use crate::{group, user};

/// `ORG/RULE`. The rule's is any name that the API can have stored, not a [`Name`] alone: a damaged
/// one is deleted by it.
#[derive(Debug, Clone)]
pub(crate) struct RuleName {
    org: Name,
    rule: String,
}

/// The longest name of a rule that can be stored.
const MAX_RULE_NAME: usize = 63;

fn parse_rule(s: &str) -> Result<RuleName, &'static str> {
    const FORM: &str = "ORG/RULE, with valid names";
    let (org, rule) = s.split_once('/').ok_or(FORM)?;
    let org = Name::new(org).map_err(|_| FORM)?;
    let of_name = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_');
    if rule.is_empty() || rule.len() > MAX_RULE_NAME || !rule.bytes().all(of_name) {
        return Err(FORM);
    }
    let rule = rule.into();
    Ok(RuleName { org, rule })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/RULE
    #[arg(value_parser = parse_rule)]
    name: RuleName,
}

impl One {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.name.org), self.name.rule)
    }
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/denyRules")
}

fn parse_who(s: &str) -> Result<DenyPrincipal, &'static str> {
    const FORM: &str = "all, users, service_accounts, user:PROVIDER/ID, group:PROVIDER/ID or \
                        orgs/ORG/serviceAccounts/ACCOUNT, and external:ORG, user:ORG:PROVIDER/ID or \
                        group:ORG:PROVIDER/ID of another organization";
    if let Some(org) = s.strip_prefix("external:") {
        return Ok(DenyPrincipal::External(ExternalOrganization {
            organization: Name::new(org).map_err(|_| FORM)?,
            organization_uid: None,
        }));
    }
    Ok(match s {
        "all" => DenyPrincipal::All {},
        "users" => DenyPrincipal::Users {},
        "service_accounts" => DenyPrincipal::ServiceAccounts {},
        _ => match parse_principal(s).map_err(|_| FORM)? {
            Principal::User(who) => DenyPrincipal::User(who),
            Principal::Group(who) => DenyPrincipal::Group(who),
            Principal::ServiceAccount(account) => DenyPrincipal::ServiceAccount(account),
            Principal::PlatformSupport {} => return Err(FORM),
        },
    })
}

#[derive(Subcommand, Debug)]
pub(crate) enum DenyRuleCmd {
    /// The deny rules of an organization, those on its projects among them
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Make a rule, on one project (--project ORG/PROJECT, never TORNGAT_PROJECT) or on the whole
    /// organization (--whole-org): one of the two is needed. It counts from the next request on, for `admin` too, and is
    /// never changed: make another and delete it. At most 32 in an organization
    Create {
        #[command(flatten)]
        one: One,
        /// The rule is for the organization itself and all of its projects
        #[arg(long)]
        whole_org: bool,
        /// Who it is about: all, users, service_accounts, user:PROVIDER/ID, group:PROVIDER/ID or
        /// orgs/ORG/serviceAccounts/ACCOUNT, user:local/NAME for a local user and group:local/NAME for a
        /// group of them, or the uid in the name's place. Of another organization, once both agreed
        /// that its people may come: external:ORG for everybody who comes from it, user:ORG:PROVIDER/ID or
        /// group:ORG:PROVIDER/ID. Several (at most 4): the option again
        #[arg(long = "for", value_name = "WHO", value_parser = parse_who, required = true)]
        principals: Vec<DenyPrincipal>,
        /// Whom of them it lets through, written the same way. Several (at most 4): the option again
        #[arg(long, value_name = "WHO", value_parser = parse_who)]
        except: Vec<DenyPrincipal>,
        /// A permission it takes away, as storage.volumes.delete (`torngat role show` lists those
        /// of a role). Several (at most 16): the option again
        #[arg(long = "permission", value_name = "PERMISSION", value_parser = parse_permission, required_unless_present = "changes")]
        permissions: Vec<String>,
        /// Everything that is more than reading, consoles too
        #[arg(long)]
        changes: bool,
        #[command(flatten)]
        under: Under,
    },
    /// Delete a rule: what it kept from people is theirs again, as their roles give it, from the
    /// next request on
    Delete(One),
}

/// What a new rule of `org` is on: exactly one of the two is said on the command line.
fn on(cli: &Cli, org: &Name, whole_org: bool) -> Result<Node, String> {
    match (cli.project_typed, whole_org) {
        (true, true) => return Err("give --project or --whole-org, not both".into()),
        (false, false) => {
            return Err(
                "give --project ORG/PROJECT, or --whole-org for the organization and all of its \
                 projects (TORNGAT_PROJECT is not used for this): nothing was done"
                    .into(),
            );
        }
        (false, true) => return Ok(Node::Organization { org: org.clone() }),
        (true, false) => {}
    }
    let project = cli.project.as_deref().and_then(org_and_project);
    let (its, project) = project.ok_or("--project must be ORG/PROJECT, with valid names")?;
    if its != *org {
        return Err(format!("--project is not of the organization {org}"));
    }
    Ok(Node::Project { org: its, project })
}

/// How many damaged rules `list` gives the command for.
const NAMED: usize = 5;

/// What the list of an organization's rules says beside it: that they stop everybody, and what helps.
fn warnings(org: &Name, rules: &[Value]) -> Vec<String> {
    let mut said = Vec::new();
    let stops = format!("Nobody in {org} can do anything but list and delete rules until");
    if rules.len() > MAX_DENY_RULES_PER_ORGANIZATION {
        said.push(format!(
            "warning: there are {} rules, and there can be {MAX_DENY_RULES_PER_ORGANIZATION}. \
             {stops} there are no more than that: delete some",
            rules.len()
        ));
    }
    let damaged = rules.iter();
    let damaged = damaged.filter(|r| r["status"]["state"] == "unreadable");
    let damaged: Vec<_> = damaged.map(|r| r["metadata"]["name"].as_str()).collect();
    if damaged.is_empty() {
        return said;
    }
    said.push(format!(
        "warning: {} of the rules cannot be read (unreadable). {stops} they are deleted:",
        damaged.len()
    ));
    // Only a name that `delete` takes: another could hold anything.
    let names = damaged.iter().flatten().map(|name| format!("{org}/{name}"));
    let names = names.filter(|name| parse_rule(name).is_ok()).take(NAMED);
    said.extend(names.map(|name| format!("  torngat deny-rule delete {name}")));
    if damaged.len() > NAMED {
        said.push("  and the others that the list shows as unreadable".into());
    }
    said
}

/// Warns of the groups that a rule lets through and that another group can come to be. The rule is
/// made: what cannot be read is said, and fails nothing.
async fn warn_of_names(c: &Client, org: &Name, except: &[DenyPrincipal]) {
    let groups = except.iter().filter_map(|p| match p {
        // Of another organization's provider that is not for this one to read.
        DenyPrincipal::Group(who) if who.organization.is_none() => Some(&who.provider),
        _ => None,
    });
    for provider in groups.collect::<BTreeSet<_>>() {
        match names_groups_by_name(c, org.as_str(), provider).await {
            Ok(false) => {}
            Ok(true) => eprintln!(
                "warning: {provider} names groups by name: a group deleted and made again under \
                 the name of an exception is let through too"
            ),
            Err(_) => eprintln!("note: it is not known whether {provider} names groups by a name"),
        }
    }
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &DenyRuleCmd) -> Result<(), String> {
    if cli.project_typed && !matches!(cmd, DenyRuleCmd::Create { .. }) {
        return Err(
            "--project is for create only: a rule on a project is named ORG/RULE too".into(),
        );
    }
    match cmd {
        DenyRuleCmd::List { org } => {
            let rules = list_all(c, &collection(org)).await?;
            let warnings = warnings(org, &rules);
            show_items(cli, rules, &output::DENY_RULES);
            for line in warnings {
                eprintln!("{line}");
            }
        }
        DenyRuleCmd::Get(one) => {
            print_json(&parse(&c.request("GET", &one.path(), None).await?)?);
        }
        DenyRuleCmd::Create {
            one,
            whole_org,
            principals,
            except,
            permissions,
            changes,
            under,
        } => {
            let RuleName { org, rule } = &one.name;
            let node = on(cli, org, *whole_org)?;
            let (mut principals, mut except) = (principals.clone(), except.clone());
            for who in principals.iter_mut().chain(&mut except) {
                match who {
                    DenyPrincipal::User(who) => user::by_uid(c, Some(org), who).await?,
                    DenyPrincipal::Group(who) => group::by_uid(c, Some(org), who).await?,
                    _ => {}
                }
            }
            let sets = changes.then_some(PermissionSet::Changes);
            let asked = CreateDenyRuleRequest {
                node,
                spec: NewDenyRuleSpec {
                    principals,
                    except: except.clone(),
                    permissions: permissions.clone(),
                    sets: sets.into_iter().collect(),
                    condition: under.asked()?,
                },
            };
            asked.validate().map_err(|e| e.to_string())?;
            let path = format!("{}?deny_rule_id={rule}", collection(org));
            let body = json!(asked).to_string().into_bytes();
            answer(&c.request("POST", &path, Some(body)).await?);
            eprintln!("to take it back: torngat deny-rule delete {org}/{rule}");
            warn_of_names(c, org, &except).await;
        }
        DenyRuleCmd::Delete(one) => {
            answer(&c.request("DELETE", &one.path(), None).await?);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn who_a_deny_rule_is_about() {
        for kind in ["all", "users", "service_accounts"] {
            assert_eq!(json!(parse_who(kind).unwrap()), json!({"kind": kind}));
        }
        assert_eq!(
            json!(parse_who("group:corp//ops").unwrap()),
            json!({"kind": "group", "provider": "corp", "id": "/ops"})
        );
        let owner = json!({"kind": "organization", "org": "acme"});
        assert_eq!(
            json!(parse_who("orgs/acme/serviceAccounts/app").unwrap()),
            json!({"kind": "service_account", "owner": owner, "account": "app"})
        );
        assert_eq!(
            json!(parse_who("external:partner").unwrap()),
            json!({"kind": "external", "organization": "partner"})
        );
        let theirs =
            json!({"kind": "group", "organization": "partner", "provider": "corp", "id": "ops"});
        assert_eq!(json!(parse_who("group:partner:corp/ops").unwrap()), theirs);
        for bad in [
            "external",
            "external:",
            "external:partner/x",
            "outside:partner",
            "",
            "All",
            "all:",
            "user",
            "user:corp",
            "corp/ann",
            "acme/app",
        ] {
            assert!(parse_who(bad).is_err(), "{bad}");
        }
    }

    /// What stops the organization is said, with a command for each of the first damaged rules, and
    /// none with a name that `delete` does not take.
    #[test]
    fn what_a_list_of_deny_rules_warns_of() {
        let org = Name::new("acme").unwrap();
        let rule = |name: &str, state: &str| json!({"metadata": {"name": name}, "status": {"state": state}});
        let most = vec![rule("a", "active"); MAX_DENY_RULES_PER_ORGANIZATION];
        assert!(warnings(&org, &most).is_empty());
        let mut over = most.clone();
        over.push(rule("b", "node_gone"));
        let said = warnings(&org, &over);
        assert_eq!(said.len(), 1);
        assert!(
            said[0].contains("33 rules") && said[0].contains("delete some"),
            "{said:?}"
        );

        let said = warnings(
            &org,
            &[
                rule("a", "active"),
                rule("x_1", "unreadable"),
                rule("$(x)", "unreadable"),
            ],
        );
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("2 of the rules"), "{said:?}");
        assert_eq!(said[1], "  torngat deny-rule delete acme/x_1");
        let said = warnings(&org, &vec![rule("x", "unreadable"); NAMED + 1]);
        assert_eq!(said.len(), 1 + NAMED + 1, "{said:?}");
    }

    /// A damaged rule's name is one the store takes, which is not always a [`Name`]; it is never
    /// more than one part of the path.
    #[test]
    fn a_deny_rule_is_named_with_its_organization() {
        let of = |s: &str| parse_rule(s).map(|name| One { name }.path());
        assert_eq!(of("acme/_9-").unwrap(), "/v1/orgs/acme/denyRules/_9-");
        let long = "a".repeat(MAX_RULE_NAME);
        assert!(of(&format!("acme/{long}")).is_ok());
        assert!(of(&format!("acme/{long}a")).is_err());
        for bad in [
            "suspension",
            "acme/",
            "/x",
            "acme/a/b",
            "acme/..",
            "acme/a?b",
            "acme/A",
        ] {
            assert!(of(bad).is_err(), "{bad}");
        }
    }
}
