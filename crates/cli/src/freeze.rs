//! `torngat freeze`: refuses a customer's changes, stops the instances and keeps them stopped, and
//! lifts that again. For the operator.

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::Name;

use crate::common::{list_all, org_and_project, parse, parse_name, print_json, show_items};
use crate::http::Client;
use crate::members::confirm;
use crate::tenancy::{ProjectName, parse_project, parse_uuid};
use crate::{Cli, output};

const FREEZES: &str = "/v1/platform/freezes";

/// How far a freeze goes.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// The customer's changes are refused; the instances run
    Changes,
    /// The instances are stopped too, and none starts
    Stopped,
}

impl Level {
    /// As the API has it.
    fn as_sent(self) -> &'static str {
        match self {
            Self::Changes => "changes",
            Self::Stopped => "stopped",
        }
    }
}

/// What the customer may still delete.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deletes {
    /// Nothing
    Refused,
    /// What is in the organization or the project, not that itself. Its disks are erased
    Allowed,
}

impl Deletes {
    /// As the API has it.
    fn as_sent(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Allowed => "allowed",
        }
    }
}

/// What a freeze says.
#[derive(Args, Debug)]
pub(crate) struct Why {
    /// Why, at most 500 bytes. The customer reads it
    #[arg(long)]
    reason: String,
    /// For the operator, a ticket's number for example, at most 500 bytes. The customer never
    /// reads it
    #[arg(long)]
    note: Option<String>,
    /// How far it goes
    #[arg(long, value_enum, default_value = "stopped")]
    level: Level,
    /// Whether the customer may delete what is in it, disks and what they hold included
    #[arg(long, value_enum, default_value = "refused")]
    deletes: Deletes,
}

#[derive(Subcommand, Debug)]
pub(crate) enum FreezeCmd {
    /// Freeze an organization: its changes are refused, and the instances of all its projects are
    /// stopped and none starts, until the freeze is lifted. With `--level changes` they run on.
    /// Nothing is deleted. Asks you to type the organization's name
    Org {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        why: Why,
        /// Confirm without a terminal: the organization's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Freeze a project: its changes are refused, and its instances are stopped and none starts,
    /// until the freeze is lifted. With `--level changes` they run on. Nothing is deleted. Asks you
    /// to type the project's name
    Project {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        why: Why,
        /// Confirm without a terminal: the project's name again, without its organization
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Change how far a freeze goes, whether it allows deletes, or both. `--level stopped` asks you to
    /// type the name of what is frozen
    Change {
        /// The freeze's id, or what it is on: ORG or ORG/PROJECT
        #[arg(value_parser = parse_target)]
        freeze: Target,
        /// How far it goes. With `changes`, the instances that should run start at once
        #[arg(long, value_enum, required_unless_present = "deletes")]
        level: Option<Level>,
        /// Whether the customer may delete what is in it, disks and what they hold included
        #[arg(long, value_enum)]
        deletes: Option<Deletes>,
        /// Why, at most 500 bytes. Kept with the freeze, for the operator
        #[arg(long)]
        reason: String,
        /// Confirm `--level stopped` without a terminal: the name of the organization, or of the
        /// project without its organization
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Lift a freeze: the instances that should run start again, unless another freeze is on them, of
    /// the organization or of the project
    Lift {
        /// The freeze's id, or what it is on: ORG or ORG/PROJECT
        #[arg(value_parser = parse_target)]
        freeze: Target,
        /// Why, at most 500 bytes. Kept with the freeze, for the operator
        #[arg(long)]
        reason: String,
    },
    /// The freezes in force, or those that were lifted
    List {
        /// Only those of this organization and its projects
        #[arg(long, value_parser = parse_name)]
        org: Option<Name>,
        /// Those that were lifted
        #[arg(long)]
        lifted: bool,
    },
    /// A freeze in force, and which of its instances their nodes have not reported stopped
    Show {
        /// The freeze's id, or what it is on: ORG or ORG/PROJECT
        #[arg(value_parser = parse_target)]
        freeze: Target,
    },
}

/// A freeze by its id, or by the organization or project it is on. A name that is a whole UUID is
/// taken for an id; no id that is made is one, as they start with a digit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Id(String),
    Of(Name, Option<Name>),
}

fn parse_target(s: &str) -> Result<Target, &'static str> {
    if let Ok(id) = parse_uuid(s) {
        return Ok(Target::Id(id));
    }
    if let Some((org, project)) = org_and_project(s) {
        return Ok(Target::Of(org, Some(project)));
    }
    Name::new(s)
        .map(|org| Target::Of(org, None))
        .map_err(|_| "a freeze's id, ORG or ORG/PROJECT")
}

/// The organization `org` or its project `project`: how it is confirmed, and what a freeze of it at
/// `level` does.
fn does<'a>(
    org: &'a Name,
    project: Option<&'a Name>,
    level: Level,
) -> ((&'static str, &'a Name), String) {
    let (named, on, instances) = match project {
        None => (
            ("organization", org),
            format!("organization {org}"),
            "the instances of all its projects",
        ),
        Some(p) => (
            ("project", p),
            format!("project {org}/{p}"),
            "its instances",
        ),
    };
    let does = match level {
        Level::Changes => "refuses every change in it".to_owned(),
        Level::Stopped => format!("stops {instances}"),
    };
    (
        named,
        format!("Freezing {on} {does} until the freeze is lifted."),
    )
}

/// Freezes `org`, or its project `project`, once its name is confirmed.
async fn make(
    c: &Client,
    org: &Name,
    project: Option<&Name>,
    why: &Why,
    confirmed: Option<&Name>,
) -> Result<(), String> {
    let (named, does) = does(org, project, why.level);
    let mut body = json!({"organization": org, "level": why.level.as_sent(),
        "deletes": why.deletes.as_sent(), "reason": why.reason});
    let leaves = output::leaves(&body);
    eprintln!("{does} The customer reads the reason. {leaves}");
    confirm(named, confirmed)?;
    if let Some(p) = project {
        body["project"] = json!(p);
    }
    if let Some(note) = &why.note {
        body["note"] = json!(note);
    }
    let body = body.to_string().into_bytes();
    show(&parse(&c.request("POST", FREEZES, Some(body)).await?)?);
    Ok(())
}

fn show(freeze: &Value) {
    print_json(freeze);
    eprintln!("{}", output::freeze_line(freeze));
}

/// The freeze on `org` itself, or on its project `project`, as the list has it.
async fn listed(c: &Client, org: &Name, project: Option<&Name>) -> Result<Value, String> {
    let of_project = project.map(|p| format!("&project={p}"));
    let path = format!("{FREEZES}?org={org}{}", of_project.unwrap_or_default());
    let project = project.map(Name::as_str);
    let mut all = list_all(c, &path).await?.into_iter();
    let found = all.find(|f| f["project"].as_str() == project);
    found.ok_or_else(|| match project {
        Some(_) => format!(
            "the project has no freeze of its own; its organization's: torngat freeze show {org}"
        ),
        None => format!(
            "the organization has no freeze of its own; its projects': torngat freeze list --org {org}"
        ),
    })
}

/// The id in `freeze`; `None`: its record cannot be read.
fn id_of(freeze: &Value) -> Result<Option<String>, &'static str> {
    freeze["uid"].as_str().map(parse_uuid).transpose()
}

/// Changes the freeze that `target` names, to `stopped` once the name of what it is on is confirmed.
async fn change(
    c: &Client,
    target: &Target,
    (level, deletes): (Option<Level>, Option<Deletes>),
    reason: &str,
    confirmed: Option<&Name>,
) -> Result<(), String> {
    let (id, on) = match target {
        Target::Id(id) => (id.clone(), None),
        Target::Of(org, project) => {
            let found = listed(c, org, project.as_ref()).await?;
            let id = id_of(&found)?;
            let id = id.ok_or("its record cannot be read, so it cannot be changed: lift it")?;
            (id, Some((org.clone(), project.clone())))
        }
    };
    let one = format!("{FREEZES}/{id}");
    match level {
        Some(Level::Stopped) => {
            let (org, project) = match on {
                Some(on) => on,
                None => frozen_by(&parse(&c.request("GET", &one, None).await?)?)?,
            };
            let (named, does) = does(&org, project.as_ref(), Level::Stopped);
            eprintln!("{does}");
            confirm(named, confirmed)?;
        }
        Some(Level::Changes) => eprintln!("{}", output::STARTS_AGAIN),
        None => {}
    }
    let mut body = json!({"reason": reason});
    if let Some(level) = level {
        body["level"] = json!(level.as_sent());
    }
    if let Some(deletes) = deletes {
        body["deletes"] = json!(deletes.as_sent());
    }
    let body = body.to_string().into_bytes();
    let changed = parse(&c.request("PATCH", &one, Some(body)).await?)?;
    show(&changed);
    eprintln!("{}", output::leaves(&changed));
    Ok(())
}

/// The organization or project that `freeze` is on.
fn frozen_by(freeze: &Value) -> Result<(Name, Option<Name>), String> {
    let name = |of: &str| {
        let name = freeze[of].as_str().map(Name::new).transpose();
        name.map_err(|_| format!("the answer names no {of}"))
    };
    let org = name("organization")?.ok_or("the answer names no organization")?;
    Ok((org, name("project")?))
}

/// Lifts the freeze that `target` names, by its id, which it prints first: sent again by the names
/// after a lost answer, the command would find a later freeze. By the names only one whose record
/// cannot be read, which has no id.
async fn lift(c: &Client, target: &Target, reason: &str) -> Result<(), String> {
    let mut body = json!({"reason": reason});
    let by_id = |id: &str| format!("{FREEZES}/{id}:lift");
    let path = match target {
        Target::Id(id) => by_id(id),
        Target::Of(org, project) => {
            let found = listed(c, org, project.as_ref()).await?;
            if let Some(id) = id_of(&found)? {
                eprintln!("{}", output::lifting_line(&found, &id));
                by_id(&id)
            } else {
                body["organization"] = json!(org);
                if let Some(p) = project {
                    body["project"] = json!(p);
                }
                format!("{FREEZES}:lift")
            }
        }
    };
    let body = body.to_string().into_bytes();
    let lifted = parse(&c.request("POST", &path, Some(body)).await?)?;
    print_json(&lifted);
    // It is lifted, whatever comes of this question.
    let left = match lifted["organization"].as_str().map(Name::new) {
        Some(Ok(org)) => list_all(c, &format!("{FREEZES}?org={org}")).await.ok(),
        _ => None,
    };
    eprintln!("{}", output::lifted_line(&lifted, left.as_deref()));
    Ok(())
}

pub(crate) async fn freeze(c: &Client, cli: &Cli, cmd: &FreezeCmd) -> Result<(), String> {
    match cmd {
        FreezeCmd::Org { name, why, confirm } => make(c, name, None, why, confirm.as_ref()).await,
        FreezeCmd::Project { name, why, confirm } => {
            let ProjectName { org, project } = name;
            make(c, org, Some(project), why, confirm.as_ref()).await
        }
        FreezeCmd::Change {
            freeze,
            level,
            deletes,
            reason,
            confirm,
        } => change(c, freeze, (*level, *deletes), reason, confirm.as_ref()).await,
        FreezeCmd::Lift { freeze, reason } => lift(c, freeze, reason).await,
        FreezeCmd::List { org, lifted } => {
            let state = if *lifted { "lifted" } else { "in_force" };
            let of_org = org.as_ref().map(|o| format!("&org={o}"));
            let path = format!("{FREEZES}?state={state}{}", of_org.unwrap_or_default());
            show_items(cli, list_all(c, &path).await?, &output::FREEZES);
            Ok(())
        }
        FreezeCmd::Show { freeze } => {
            let (found, id) = match freeze {
                Target::Id(id) => (Value::Null, Some(id.clone())),
                Target::Of(org, project) => {
                    let found = listed(c, org, project.as_ref()).await?;
                    let id = id_of(&found)?;
                    (found, id)
                }
            };
            show(&match id {
                Some(id) => parse(&c.request("GET", &format!("{FREEZES}/{id}"), None).await?)?,
                None => found,
            });
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tests::n;

    #[test]
    fn a_freeze_is_named_by_its_id_or_by_what_it_is_on() {
        let id = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
        assert_eq!(parse_target(id), Ok(Target::Id(id.into())));
        let of = |s| parse_target(s).unwrap();
        assert_eq!(of("acme"), Target::Of(n("acme"), None));
        assert_eq!(of("acme/web"), Target::Of(n("acme"), Some(n("web"))));
        for bad in ["", "acme/", "acme/web/x", "a?b", &id[1..], "Acme"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }
}
