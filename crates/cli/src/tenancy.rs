use std::fmt::Write as _;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;

use crate::Cli;
use crate::common::{
    NameArg, answer, org_and_project, parse, parse_name, patch_spec, print_json, show_list,
};
use crate::http::Client;
use crate::members::confirm;
use crate::output;

const ORGS_PATH: &str = "/v1/platform/organizations";

/// The texts of an organization or a project.
#[derive(Args, Debug)]
pub(crate) struct Texts {
    /// A name for people, at most 128 bytes: it may change, and need not be unique
    #[arg(long)]
    display_name: Option<String>,
    /// At most 256 bytes
    #[arg(long)]
    description: Option<String>,
}

impl Texts {
    /// A spec of the texts that were given.
    fn spec(&self) -> Value {
        let mut spec = json!({});
        for (field, text) in [
            ("display_name", &self.display_name),
            ("description", &self.description),
        ] {
            if let Some(text) = text {
                spec[field] = json!(text);
            }
        }
        spec
    }

    fn create_body(&self) -> Vec<u8> {
        json!({"spec": self.spec()}).to_string().into_bytes()
    }

    async fn update(&self, c: &Client, path: &str) -> Result<(), String> {
        if self.display_name.is_none() && self.description.is_none() {
            return Err("give --display-name or --description, or both".into());
        }
        patch_spec(c, path, self.spec()).await.map(drop)
    }
}

/// A UUID as `uuidgen` writes it. Anything else is refused here: it would go in an address.
pub(crate) fn parse_uuid(s: &str) -> Result<String, &'static str> {
    let shape = s.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    if s.len() == 36 && shape {
        Ok(s.into())
    } else {
        Err("not a UUID")
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum OrgCmd {
    List,
    #[command(visible_alias = "show")]
    Get(NameArg),
    /// Create an organization. Its name never changes and is never given to another one
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        texts: Texts,
        /// A UUID of your own for this create: the same command sent again with it makes nothing
        /// twice and answers the organization the first one made. With other content it is refused
        #[arg(long, value_parser = parse_uuid)]
        request_id: Option<String>,
    },
    /// Change the display name or the description
    Update {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        texts: Texts,
    },
    /// Delete an organization in which there is no project any more. Its name is never given to
    /// another one. Asks you to type the organization's name
    Delete {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Confirm without a terminal: the organization's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
}

/// `ORG/PROJECT`.
#[derive(Debug, Clone)]
pub(crate) struct ProjectName {
    pub(crate) org: Name,
    pub(crate) project: Name,
}

pub(crate) fn parse_project(s: &str) -> Result<ProjectName, &'static str> {
    let (org, project) = org_and_project(s).ok_or("ORG/PROJECT, with valid names")?;
    Ok(ProjectName { org, project })
}

#[derive(Subcommand, Debug)]
pub(crate) enum ProjectCmd {
    /// The projects of an organization
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
    },
    /// Create a project in an organization
    Create {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        texts: Texts,
    },
    /// Change the display name or the description
    Update {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        texts: Texts,
    },
    /// Delete a project in which there is nothing any more. Its name can be used again
    Delete {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        /// The project's `metadata.uid`; without it, that of the project of this name now, which
        /// is printed. A script that may send the delete again gives it: another project can
        /// have the name by then
        #[arg(long, value_parser = parse_uuid)]
        uid: Option<String>,
    },
}

async fn show(c: &Client, path: &str) -> Result<(), String> {
    print_json(&parse(&c.request("GET", path, None).await?)?);
    Ok(())
}

async fn delete(c: &Client, path: &str) -> Result<(), String> {
    answer(&c.request("DELETE", path, None).await?);
    Ok(())
}

pub(crate) async fn org(c: &Client, cli: &Cli, cmd: &OrgCmd) -> Result<(), String> {
    match cmd {
        OrgCmd::List => show_list(c, cli, ORGS_PATH, &output::ORGS).await,
        OrgCmd::Get(a) => show(c, &format!("{ORGS_PATH}/{}", a.name)).await,
        OrgCmd::Create {
            name,
            texts,
            request_id,
        } => {
            let mut path = format!("{ORGS_PATH}?organization_id={name}");
            if let Some(id) = request_id {
                let _ = write!(path, "&request_id={id}");
            }
            answer(&c.request("POST", &path, Some(texts.create_body())).await?);
            Ok(())
        }
        OrgCmd::Update { name, texts } => texts.update(c, &format!("/v1/orgs/{name}")).await,
        OrgCmd::Delete {
            name,
            confirm: confirmed,
        } => {
            eprintln!(
                "Deleting organization {name} cannot be undone, and its name can never be used \
                 again."
            );
            confirm(("organization", name), confirmed.as_ref())?;
            delete(c, &format!("{ORGS_PATH}/{name}")).await
        }
    }
}

pub(crate) async fn project(c: &Client, cli: &Cli, cmd: &ProjectCmd) -> Result<(), String> {
    let path = |n: &ProjectName| format!("/v1/orgs/{}/projects/{}", n.org, n.project);
    match cmd {
        ProjectCmd::List { org } => {
            let path = format!("/v1/orgs/{org}/projects");
            show_list(c, cli, &path, &output::ORG_PROJECTS).await
        }
        ProjectCmd::Get { name } => show(c, &path(name)).await,
        ProjectCmd::Create { name, texts } => {
            let ProjectName { org, project } = name;
            let path = format!("/v1/orgs/{org}/projects?project_id={project}");
            answer(&c.request("POST", &path, Some(texts.create_body())).await?);
            Ok(())
        }
        ProjectCmd::Update { name, texts } => texts.update(c, &path(name)).await,
        ProjectCmd::Delete { name, uid } => {
            let path = path(name);
            let ProjectName { org, project } = name;
            let again = format!("torngat project delete {org}/{project} --uid");
            let uid = match uid {
                Some(uid) => uid.clone(),
                None => {
                    // What it left may still be there: only a delete that names the uid goes on.
                    let found = c.request("GET", &path, None).await.map_err(|e| match e {
                        e if e.status == 404 => format!(
                            "{e}\nIf it was deleted and its clean-up was cut short, send the \
                             delete again with the uid it printed: {again} UID"
                        ),
                        e => e.into(),
                    })?;
                    let found = parse(&found)?;
                    let uid = found["metadata"]["uid"].as_str().unwrap_or_default();
                    let uid = parse_uuid(uid).map_err(|e| format!("the project's uid is {e}"))?;
                    eprintln!("deleting it; to send this delete again: {again} {uid}");
                    uid
                }
            };
            delete(c, &format!("{path}?uid={uid}")).await
        }
    }
}
