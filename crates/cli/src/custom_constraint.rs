//! `torngat custom-constraint`: an organization's own constraints, each with a formula, on what is made and
//! changed in all its projects.
//!
//! A constraint is always named with its organization, `ORG/CONSTRAINT`. The API checks the formula; here is
//! only what can be said without reading it as CEL.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args, Subcommand};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::custom_constraint::{
    ConstrainedKind, ConstrainedMethod, CreateCustomConstraintRequest,
    UpdateCustomConstraintRequest, scan,
};

use crate::Cli;
use crate::common::{answer, org_and_project, parse, parse_name, patch, print_json, show_list};
use crate::http::Client;
use crate::input::{holds_private_key, path_arg};
use crate::members::confirm;
use crate::output::{self, FileArg};
use crate::tag::parse_tag;

/// `ORG/CONSTRAINT`.
#[derive(Debug, Clone)]
pub(crate) struct LimitName {
    org: Name,
    limit: Name,
}

fn parse_limit(s: &str) -> Result<LimitName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, limit) = org_and_project(s).ok_or("ORG/CONSTRAINT, with valid names")?;
    Ok(LimitName { org, limit })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/CONSTRAINT
    #[arg(value_parser = parse_limit)]
    name: LimitName,
}

impl One {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.name.org), self.name.limit)
    }
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/constraints/custom")
}

/// A word of the API.
fn word<T: DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(s.into()).ok()
}

fn parse_kind(s: &str) -> Result<ConstrainedKind, &'static str> {
    word(s).ok_or("instance, volume, image or network")
}

fn parse_method(s: &str) -> Result<ConstrainedMethod, &'static str> {
    word(s).ok_or("create or update")
}

/// `PROJECT/NAME`, of an object that exists.
fn parse_existing(s: &str) -> Result<(Name, Name), &'static str> {
    org_and_project(s).ok_or("PROJECT/NAME, with valid names")
}

/// The formula, given in one of two ways.
#[derive(Args, Debug)]
pub(crate) struct Formula {
    /// The formula, in CEL: a request passes when it is true. In quotes, as 'resource.spec.vcpus <= 8'
    #[arg(long, value_name = "FORMULA", conflicts_with = "expression_file")]
    expression: Option<String>,
    /// A file with the formula. Blank space before and after it is not sent
    #[arg(long, value_name = "FILE", value_parser = path_arg())]
    expression_file: Option<PathBuf>,
}

impl Formula {
    fn text(&self) -> Result<Option<String>, String> {
        match &self.expression_file {
            Some(file) => {
                // The end of a line as some editors write it: a formula has no such character.
                let text = read(file, "--expression-file")?.replace("\r\n", "\n");
                Ok(Some(text.trim().to_owned()))
            }
            None => Ok(self.expression.clone()),
        }
    }
}

fn read(path: &Path, option: &'static str) -> Result<String, String> {
    let file = FileArg::given(path.to_path_buf(), option);
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {file}: {e}"))?;
    // Everybody of the organization reads a formula.
    if holds_private_key(text.as_bytes()) {
        return Err(format!("{file} holds a private key: nothing was sent"));
    }
    Ok(text)
}

#[derive(Subcommand, Debug)]
pub(crate) enum CustomConstraintCmd {
    /// The custom constraints of an organization
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Make a constraint, in all the projects of the organization. It counts from the next request on, for
    /// `admin` too; what exists stays as it is. At most 8 on one kind
    #[command(group = ArgGroup::new("formula").required(true).args(["expression", "expression_file"]))]
    Create {
        #[command(flatten)]
        one: One,
        /// What it is on: instance, volume, image or network
        #[arg(long, value_parser = parse_kind)]
        kind: ConstrainedKind,
        /// When it counts: create, update or both, with a comma
        #[arg(long, value_delimiter = ',', value_parser = parse_method, default_value = "create,update")]
        on: Vec<ConstrainedMethod>,
        #[command(flatten)]
        formula: Formula,
        /// What the person whose request is refused reads
        #[arg(long)]
        message: String,
    },
    /// Change what is given of a constraint, in one step: there is no moment without it. Its kind stays. Of
    /// two changes of the same field at once, the later stays
    #[command(group = ArgGroup::new("change").required(true).multiple(true)
        .args(["on", "expression", "expression_file", "message"]))]
    Update {
        #[command(flatten)]
        one: One,
        /// When it counts from now on: create, update or both, with a comma
        #[arg(long, value_delimiter = ',', value_parser = parse_method)]
        on: Option<Vec<ConstrainedMethod>>,
        #[command(flatten)]
        formula: Formula,
        /// What the person whose request is refused reads
        #[arg(long)]
        message: Option<String>,
    },
    /// Try a formula on one object, as if it were made: `true` passes, `false` and `no_answer` do not.
    /// Nothing is made, changed or stored
    #[command(group = ArgGroup::new("formula").required(true).args(["expression", "expression_file"]))]
    Test {
        #[arg(long, value_parser = parse_name)]
        org: Name,
        #[command(flatten)]
        formula: Formula,
        /// What the object is: instance, volume, image or network
        #[arg(long, value_parser = parse_kind)]
        kind: ConstrainedKind,
        /// An object that exists. You must be allowed to read it, and its project's tags
        #[arg(long, value_name = "PROJECT/NAME", value_parser = parse_existing)]
        existing: Option<(Name, Name)>,
        /// A file with the object in JSON, as the API takes it to make one, with its name beside:
        /// {"name": ..., "labels": {...}, "spec": {...}}. With --existing: what that one is changed to
        #[arg(long, value_name = "FILE", value_parser = path_arg(), required_unless_present = "existing")]
        object_file: Option<PathBuf>,
        /// The name of the project it would be in, which need not exist. Of one that does, its tags are
        /// not looked up: give each one with --tag
        #[arg(long, value_name = "NAME", value_parser = parse_name,
            conflicts_with = "existing", required_unless_present = "existing")]
        in_project: Option<Name>,
        /// A tag that this project would have. Once for each
        #[arg(long, value_name = "KEY=VALUE", value_parser = parse_tag, conflicts_with = "existing")]
        tag: Vec<(Name, Name)>,
    },
    /// Delete a constraint: what it refused can be made again from the next request on
    Delete(One),
    /// Delete all the custom constraints of an organization, only when they cannot be read. After an
    /// update of the platform ask its operator first: they may be read again later. Asks you to type
    /// the organization's name
    DeleteAll {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// Confirm without a terminal: the organization's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &CustomConstraintCmd) -> Result<(), String> {
    if cli.project_typed {
        return Err(
            "a custom constraint is for all the projects of its organization: --project is not \
             for it, and nothing was done. A formula can read project.name"
                .into(),
        );
    }
    match cmd {
        CustomConstraintCmd::List { org } => {
            return show_list(c, cli, &collection(org), &output::CUSTOM_CONSTRAINTS).await;
        }
        CustomConstraintCmd::Get(one) => {
            print_json(&parse(&c.request("GET", &one.path(), None).await?)?);
        }
        CustomConstraintCmd::Create {
            one,
            kind,
            on,
            formula,
            message,
        } => {
            let LimitName { org, limit } = &one.name;
            let asked = CreateCustomConstraintRequest {
                kind: *kind,
                on: on.iter().copied().collect(),
                expression: formula.text()?.unwrap_or_default(),
                message: message.clone(),
            };
            let body = json!(asked).to_string().into_bytes();
            let checked = asked.named(limit.clone()).validate();
            checked.map_err(|e| e.to_string())?;
            let path = format!("{}?custom_constraint_id={limit}", collection(org));
            answer(&c.request("POST", &path, Some(body)).await?);
            eprintln!("to take it back: torngat custom-constraint delete {org}/{limit}");
        }
        CustomConstraintCmd::Update {
            one,
            on,
            formula,
            message,
        } => {
            let asked = UpdateCustomConstraintRequest {
                on: on.as_ref().map(|on| on.iter().copied().collect()),
                expression: formula.text()?,
                message: message.clone(),
                etag: None,
            };
            asked.validate().map_err(|e| e.to_string())?;
            patch(c, &one.path(), &json!(asked)).await?;
        }
        CustomConstraintCmd::Test {
            org,
            formula,
            kind,
            existing,
            object_file,
            in_project,
            tag,
        } => {
            let expression = formula.text()?.unwrap_or_default();
            scan(&expression).map_err(|e| e.to_string())?;
            let mut body = json!({ "expression": expression });
            if let Some(path) = object_file {
                let text = read(path, "--object-file")?;
                // Not the parser's own words: they can hold a part of the file.
                let object: Value = serde_json::from_str(&text)
                    .map_err(|_| "the file given to --object-file is not JSON")?;
                let kind = json!(kind);
                body["object"] = json!({});
                body["object"][kind.as_str().unwrap_or_default()] = object;
            }
            if let Some((project, name)) = existing {
                body["existing"] = json!({"kind": kind, "project": project, "name": name});
            }
            if let Some(name) = in_project {
                let mut tags = BTreeMap::new();
                for (key, value) in tag {
                    if tags.insert(key, value).is_some() {
                        return Err("a tag key is given twice".into());
                    }
                }
                body["project"] = json!({"name": name, "tags": tags});
            }
            let path = format!("{}:test", collection(org));
            let body = body.to_string().into_bytes();
            answer(&c.request("POST", &path, Some(body)).await?);
        }
        CustomConstraintCmd::Delete(one) => {
            answer(&c.request("DELETE", &one.path(), None).await?);
        }
        CustomConstraintCmd::DeleteAll {
            org,
            confirm: confirmed,
        } => {
            eprintln!(
                "Deleting all the custom constraints of {org} cannot be undone: nothing is held \
                 to them any more."
            );
            confirm(("organization", org), confirmed.as_ref())?;
            answer(&c.request("DELETE", &collection(org), None).await?);
        }
    }
    Ok(())
}
