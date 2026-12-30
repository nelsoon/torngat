use std::fmt::Write as _;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::Node;

use crate::Cli;
use crate::common::{
    NameArg, answer, org_and_project, parse, parse_name, patch_spec, print_json, show_list,
};
use crate::http::Client;
use crate::input::path_arg;
use crate::members::confirm;
use crate::moves::{self, To};
use crate::nodes::made_until;
use crate::output;
use crate::quota::ProjectLimits;
use crate::session::SwitchArgs;
use crate::suspension::{self, Target, Why};

const ORGS_PATH: &str = "/v1/platform/organizations";

/// The texts of an organization, a folder or a project.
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

/// How long a person's session lasts: `null` for `unset`, which takes away what was set.
fn parse_session_length(s: &str) -> Result<Value, &'static str> {
    if s == "unset" {
        return Ok(Value::Null);
    }
    let n: u32 = s.parse().map_err(|_| "not a number, nor `unset`")?;
    Ok(json!(n))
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

/// The constraints of an organization that a command changes.
#[derive(Args, Debug)]
#[group(required = true, multiple = true)]
pub(crate) struct Limits {
    /// The most vCPUs of an instance, or `none`
    #[arg(long, value_parser = parse_limit)]
    max_vcpus: Option<Limit>,
    /// The most memory of an instance in MiB, or `none`
    #[arg(long, value_parser = parse_limit)]
    max_memory_mib: Option<Limit>,
    /// The largest volume in GiB, the boot disk of an instance too, or `none`
    #[arg(long, value_parser = parse_limit)]
    max_volume_gib: Option<Limit>,
    /// Where the images of the projects may come from: `uploads_only` refuses those fetched from an
    /// address, `none` all of them. The platform's images can be used all the same
    #[arg(long, value_parser = ["any", "uploads_only", "none"])]
    project_images: Option<String>,
    /// Whether a project may have a network with external addresses (`true` or `false`)
    #[arg(long, action = clap::ArgAction::Set)]
    external_networks: Option<bool>,
    /// Take away every limit that is not given here, instead of keeping it
    #[arg(long)]
    replace: bool,
}

/// `None`: no limit.
#[derive(Debug, Clone, Copy)]
struct Limit(Option<u64>);

fn parse_limit(s: &str) -> Result<Limit, &'static str> {
    if s == "none" {
        return Ok(Limit(None));
    }
    let n = s.parse().map_err(|_| "not a number, nor `none`")?;
    Ok(Limit(Some(n)))
}

impl Limits {
    /// Sets in `spec` the limits that were given.
    fn set(&self, spec: &mut Value) {
        let number = |limit: &Option<Limit>| limit.map(|l| json!(l.0));
        for (at, limit) in [
            (
                ["compute", "max_instance", "vcpus"],
                number(&self.max_vcpus),
            ),
            (
                ["compute", "max_instance", "memory_mib"],
                number(&self.max_memory_mib),
            ),
        ] {
            if let Some(limit) = limit {
                spec[at[0]][at[1]][at[2]] = limit;
            }
        }
        for (at, limit) in [
            (["storage", "max_volume_gib"], number(&self.max_volume_gib)),
            (
                ["compute", "project_images"],
                self.project_images.as_ref().map(|p| json!(p)),
            ),
            (
                ["network", "external_networks"],
                self.external_networks.map(|e| json!(e)),
            ),
        ] {
            if let Some(limit) = limit {
                spec[at[0]][at[1]] = limit;
            }
        }
    }

    /// Changes those at `path` as they are now: a change made by someone else meanwhile is refused
    /// (`409`) rather than lost.
    async fn change(&self, c: &Client, path: &str) -> Result<(), String> {
        let now = parse(&c.request("GET", path, None).await?)?;
        let mut spec = match &now["spec"] {
            _ if self.replace => json!({}),
            Value::Null => {
                return Err(
                    "the constraints that are stored cannot be read: give all that you want with \
                     --replace"
                        .into(),
                );
            }
            spec => spec.clone(),
        };
        self.set(&mut spec);
        let body = json!({"spec": spec, "etag": now["etag"]});
        let body = body.to_string().into_bytes();
        answer(&c.request("PUT", path, Some(body)).await?);
        Ok(())
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum ConstraintsCmd {
    /// Show the constraints
    #[command(visible_alias = "get")]
    Show(NameArg),
    /// Change the constraints given and keep the others. What exists already stays as it is
    Set {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        limits: Limits,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum OrgQuotaCmd {
    /// Show the limits, and what the organization holds
    Get(NameArg),
}

#[derive(Subcommand, Debug)]
pub(crate) enum ProjectQuotaCmd {
    /// Show the project's own limits, what it holds, and the limits of its organization
    Get {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
    },
    /// Set limits of one project; those not given stay. They hold beside the organization's and never lift
    /// them. A limit below what the project holds deletes and stops nothing: nothing more of it can be made.
    /// For who has `tenancy.projectQuotas.update` on the organization, as its `admin` has
    Set {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        limits: Box<ProjectLimits>,
    },
    /// Take all the project's own limits off: the organization's alone hold it then
    Reset {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum OrgCmd {
    List,
    /// Switch to another organization: later commands act there, in every terminal of this user, until the
    /// next switch. With a session of your own there, to that one. Else to one that is made of your session at
    /// your own organization (--session, or the one there is), where the administrators of both allow it
    /// (`torngat external-org`): it is renewed with that one and over with it, and what you may do there is
    /// what a role there gives
    Switch(SwitchArgs),
    /// Suspend an organization: its changes are refused, and the instances of all its projects are stopped and none starts,
    /// until the suspension ends. With `--level changes` they run on. Nothing is deleted. Asks you
    /// to type the organization's name. For the operator
    Suspend {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        why: Why,
        /// Confirm without a terminal: the organization's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// End the suspension of an organization: the instances that should run start again, unless another
    /// suspension is on them. For the operator
    Resume {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Why, at most 500 bytes. Kept with the suspension, for the operator
        #[arg(long)]
        reason: String,
    },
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
    /// Change the display name, the description or how long a session in a browser lasts
    Update {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[command(flatten)]
        texts: Texts,
        /// How many seconds a person's session in the web interface lasts from the sign-in: 900 (15
        /// minutes) to 86400 (24 hours), or `unset` for the platform's 1 hour. For the sign-ins after it
        #[arg(long, value_name = "SECONDS", value_parser = parse_session_length)]
        web_session: Option<Value>,
        /// How many seconds a person's session of `torngat login`, or of another program, can be renewed
        /// from the sign-in: 900 (15 minutes) to 86400 (24 hours), or `unset` for the platform's 8
        /// hours. For the sign-ins after it
        #[arg(long, value_name = "SECONDS", value_parser = parse_session_length)]
        cli_session: Option<Value>,
    },
    /// Whether the super admin of an organization opens, how many passkeys do it, and whether a code
    /// waits to be used: for the platform's operators
    SuperAdminStatus {
        #[arg(value_parser = parse_name)]
        name: Name,
    },
    /// The most that an organization may have, and what it holds, all its projects together: for its own
    /// people. The platform's operators set the limits, with `torngat quota`
    #[command(subcommand)]
    Quota(OrgQuotaCmd),
    /// The organization's super admin, an account and not a role, for its own administrators: whether it opens, its
    /// passkeys, and how often it was used
    SuperAdmin {
        #[arg(value_parser = parse_name)]
        name: Name,
    },
    /// Make the code with which somebody of an organization enrols the first passkey of its super
    /// admin, on the sign-in's page. This comes before the first identity provider. Without --recover
    /// the organization must be empty. The newest code alone can be used
    SuperAdminCode {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// The new file to write the code to
        #[arg(long, value_name = "FILE", value_parser = path_arg())]
        out: std::path::PathBuf,
        /// How long the code can be used, in seconds: 60 to 604800, a day if not given
        #[arg(long, value_name = "SECONDS")]
        ttl_seconds: Option<u64>,
        /// For an account that nobody can open, or that somebody hostile can: every passkey it has stops
        /// at once, and the code makes one new passkey its only one. Also for an organization that is in
        /// use and has no account. With an administrator's key only. Be sure who asks you for it
        #[arg(long)]
        recover: bool,
        /// Recover without a terminal: the organization's name again
        #[arg(long, value_parser = parse_name, requires = "recover")]
        confirm: Option<Name>,
    },
    /// Take a passkey away from the super admin of an organization, and end the account's session. The
    /// last one stays
    RemoveSuperAdminPasskey {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// The passkey's name, as `org super-admin` shows it
        passkey: String,
    },
    /// Constraints on what may be made in all the projects of an organization
    #[command(subcommand)]
    Constraints(ConstraintsCmd),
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
    /// Suspend a project: its changes are refused, and its instances are stopped and none starts,
    /// until the suspension ends. With `--level changes` they run on. Nothing is deleted. Asks you
    /// to type the project's name. For the operator
    Suspend {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        why: Why,
        /// Confirm without a terminal: the project's name again, without its organization
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// End the suspension of a project: the instances that should run start again, unless another
    /// suspension is on them. For the operator
    Resume {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        /// Why, at most 500 bytes. Kept with the suspension, for the operator
        #[arg(long)]
        reason: String,
    },
    /// The projects of an organization, each with the folder that it is in
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
        /// Only the projects directly in this folder
        #[arg(long, value_name = "FOLDER", value_parser = parse_name)]
        parent: Option<Name>,
    },
    #[command(visible_alias = "show")]
    Get {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
    },
    /// What a project holds, its own limits, and those of its organization, which all its projects share
    #[command(subcommand)]
    Quota(ProjectQuotaCmd),
    /// Create a project in an organization
    Create {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        /// The folder to create it in, instead of directly under the organization
        #[arg(long, value_name = "FOLDER", value_parser = parse_name)]
        parent: Option<Name>,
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
    /// Move a project into another folder of its organization, or out of its folder. Shows which roles end and
    /// which begin to count in it, then asks you to type the project's name
    Move {
        /// ORG/PROJECT
        #[arg(value_parser = parse_project)]
        name: ProjectName,
        #[command(flatten)]
        to: To,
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

/// `ORG/FOLDER`.
#[derive(Debug, Clone)]
pub(crate) struct FolderName {
    org: Name,
    folder: Name,
}

impl FolderName {
    pub(crate) fn path(&self) -> String {
        format!("/v1/orgs/{}/folders/{}", self.org, self.folder)
    }

    pub(crate) fn node(&self) -> Node {
        Node::Folder {
            org: self.org.clone(),
            folder: self.folder.clone(),
        }
    }
}

pub(crate) fn parse_folder(s: &str) -> Result<FolderName, &'static str> {
    let (org, folder) = org_and_project(s).ok_or("ORG/FOLDER, with valid names")?;
    Ok(FolderName { org, folder })
}

#[derive(Subcommand, Debug)]
pub(crate) enum FolderCmd {
    /// The folders of an organization, each with the one that it is in
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
        /// Only the folders directly in this one
        #[arg(long, value_name = "FOLDER", value_parser = parse_name)]
        parent: Option<Name>,
    },
    /// Show a folder, with every folder above it
    #[command(visible_alias = "show")]
    Get {
        /// ORG/FOLDER
        #[arg(value_parser = parse_folder)]
        name: FolderName,
    },
    /// Create a folder in an organization, or in another folder of it
    Create {
        /// ORG/FOLDER
        #[arg(value_parser = parse_folder)]
        name: FolderName,
        /// The folder to create it in. Without it, the new one is directly under the organization
        #[arg(long, value_name = "FOLDER", value_parser = parse_name)]
        parent: Option<Name>,
        #[command(flatten)]
        texts: Texts,
    },
    /// Change the display name or the description
    Update {
        /// ORG/FOLDER
        #[arg(value_parser = parse_folder)]
        name: FolderName,
        #[command(flatten)]
        texts: Texts,
    },
    /// Move a folder into another folder of its organization, or out of its folder. Shows which roles end and
    /// which begin to count in it, then asks you to type the folder's name
    Move {
        /// ORG/FOLDER
        #[arg(value_parser = parse_folder)]
        name: FolderName,
        #[command(flatten)]
        to: To,
    },
    /// Delete a folder in which there is no folder and no project any more. Its name can be used again
    Delete {
        /// ORG/FOLDER
        #[arg(value_parser = parse_folder)]
        name: FolderName,
        /// The folder's `metadata.uid`; without it, that of the folder of this name now, which is
        /// printed. A script that may send the delete again gives it: another folder can have the
        /// name by then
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
        // Done before there is a client: it chooses the session itself.
        OrgCmd::Switch(_) => Ok(()),
        OrgCmd::Suspend { name, why, confirm } => {
            suspension::make(c, name, None, why, confirm.as_ref()).await
        }
        OrgCmd::Resume { name, reason } => {
            suspension::resume(c, &Target::Of(name.clone(), None), reason).await
        }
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
        OrgCmd::Update {
            name,
            texts,
            web_session,
            cli_session,
        } => {
            let path = format!("/v1/orgs/{name}");
            let lengths = [
                ("web_session_seconds", web_session),
                ("cli_session_seconds", cli_session),
            ];
            if lengths.iter().all(|(_, lasts)| lasts.is_none()) {
                return texts.update(c, &path).await;
            }
            let mut spec = texts.spec();
            for (field, lasts) in lengths {
                if let Some(lasts) = lasts {
                    spec[field] = lasts.clone();
                }
            }
            patch_spec(c, &path, spec).await.map(drop)
        }
        OrgCmd::SuperAdminStatus { name } => {
            show(c, &format!("{ORGS_PATH}/{name}/superAdmin")).await
        }
        OrgCmd::Quota(OrgQuotaCmd::Get(a)) => show(c, &format!("/v1/orgs/{}/quota", a.name)).await,
        OrgCmd::SuperAdmin { name } => show(c, &format!("/v1/orgs/{name}/superAdmin")).await,
        OrgCmd::RemoveSuperAdminPasskey { name, passkey } => {
            let path = format!("/v1/orgs/{name}/superAdmin:removePasskey");
            let body = json!({"name": passkey}).to_string().into_bytes();
            c.request("POST", &path, Some(body)).await?;
            println!("The passkey is removed, and the account's session is over.");
            Ok(())
        }
        OrgCmd::SuperAdminCode {
            name,
            out,
            ttl_seconds,
            recover,
            confirm: confirmed,
        } => {
            let act = if *recover {
                eprintln!(
                    "Every passkey of the super admin of {name} stops at once, and its session \
                     ends. The account opens again when the new code is used."
                );
                confirm(("organization", name), confirmed.as_ref())?;
                "recoverSuperAdmin"
            } else {
                "newSetupCode"
            };
            let path = format!("{ORGS_PATH}/{name}:{act}");
            let until = made_until(c, &path, "code", out, *ttl_seconds).await;
            let until = until.inspect_err(|e| {
                if *recover && e.may_be_made() {
                    eprintln!(
                        "The account may be blocked already, by a code that is lost. Look at it with \
                         `torngat org super-admin-status {name}`, then run this again for another code."
                    );
                }
            })?;
            println!(
                "Code for the super admin of {name} written to the file given to --out (used \
                 once, expires {until})."
            );
            println!(
                "Whoever has it becomes administrator of {name}: hand it over in person or by a way \
                 that only they read."
            );
            Ok(())
        }
        OrgCmd::Constraints(cmd) => {
            let path = |name: &Name| format!("/v1/orgs/{name}/constraints");
            match cmd {
                ConstraintsCmd::Show(a) => show(c, &path(&a.name)).await,
                ConstraintsCmd::Set { name, limits } => limits.change(c, &path(name)).await,
            }
        }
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

/// `path` with the folder `parent` in its query, after `sep`.
fn in_parent(mut path: String, sep: char, parent: &Option<Name>) -> String {
    if let Some(parent) = parent {
        let _ = write!(path, "{sep}parent={parent}");
    }
    path
}

pub(crate) async fn project(c: &Client, cli: &Cli, cmd: &ProjectCmd) -> Result<(), String> {
    let path = |n: &ProjectName| format!("/v1/orgs/{}/projects/{}", n.org, n.project);
    match cmd {
        ProjectCmd::Suspend { name, why, confirm } => {
            let ProjectName { org, project } = name;
            suspension::make(c, org, Some(project), why, confirm.as_ref()).await
        }
        ProjectCmd::Resume { name, reason } => {
            let ProjectName { org, project } = name;
            suspension::resume(c, &Target::Of(org.clone(), Some(project.clone())), reason).await
        }
        ProjectCmd::List { org, parent } => {
            let path = in_parent(format!("/v1/orgs/{org}/projects"), '?', parent);
            show_list(c, cli, &path, &output::ORG_PROJECTS).await
        }
        ProjectCmd::Get { name } => show(c, &path(name)).await,
        ProjectCmd::Quota(cmd) => {
            let quota = |name| format!("{}/quota", path(name));
            let shown = match cmd {
                ProjectQuotaCmd::Get { name } => return show(c, &quota(name)).await,
                ProjectQuotaCmd::Set { name, limits } => limits.set(c, &quota(name)).await?,
                ProjectQuotaCmd::Reset { name } => {
                    parse(&c.request("DELETE", &quota(name), None).await?)?
                }
            };
            print_json(&shown);
            Ok(())
        }
        ProjectCmd::Create {
            name,
            parent,
            texts,
        } => {
            let ProjectName { org, project } = name;
            let path = format!("/v1/orgs/{org}/projects?project_id={project}");
            let path = in_parent(path, '&', parent);
            answer(&c.request("POST", &path, Some(texts.create_body())).await?);
            Ok(())
        }
        ProjectCmd::Update { name, texts } => texts.update(c, &path(name)).await,
        ProjectCmd::Move { name, to } => {
            let what = ("project", &name.org, &name.project);
            moves::go(c, what, &path(name), to).await
        }
        ProjectCmd::Delete { name, uid } => {
            let named = format!("{}/{}", name.org, name.project);
            delete_by_uid(c, "project", &named, &path(name), uid.as_deref()).await
        }
    }
}

pub(crate) async fn folder(c: &Client, cli: &Cli, cmd: &FolderCmd) -> Result<(), String> {
    match cmd {
        FolderCmd::List { org, parent } => {
            let path = in_parent(format!("/v1/orgs/{org}/folders"), '?', parent);
            show_list(c, cli, &path, &output::ORG_FOLDERS).await
        }
        FolderCmd::Get { name } => show(c, &name.path()).await,
        FolderCmd::Create {
            name,
            parent,
            texts,
        } => {
            let FolderName { org, folder } = name;
            let path = format!("/v1/orgs/{org}/folders?folder_id={folder}");
            let path = in_parent(path, '&', parent);
            answer(&c.request("POST", &path, Some(texts.create_body())).await?);
            Ok(())
        }
        FolderCmd::Update { name, texts } => texts.update(c, &name.path()).await,
        FolderCmd::Move { name, to } => {
            let what = ("folder", &name.org, &name.folder);
            moves::go(c, what, &name.path(), to).await
        }
        FolderCmd::Delete { name, uid } => {
            let named = format!("{}/{}", name.org, name.folder);
            delete_by_uid(c, "folder", &named, &name.path(), uid.as_deref()).await
        }
    }
}

/// Deletes the `kind` at `path`, which the command line calls `named`: the one that has `uid`, or the one
/// that has the name now, whose uid is printed.
async fn delete_by_uid(
    c: &Client,
    kind: &str,
    named: &str,
    path: &str,
    uid: Option<&str>,
) -> Result<(), String> {
    let again = format!("torngat {kind} delete {named} --uid");
    let uid = match uid {
        Some(uid) => uid.to_owned(),
        None => {
            // What it left may still be there: only a delete that names the uid goes on.
            let found = c.request("GET", path, None).await.map_err(|e| match e {
                e if e.status == 404 => format!(
                    "{e}\nIf it was deleted and its clean-up was cut short, send the delete again \
                     with the uid it printed: {again} UID"
                ),
                e => e.into(),
            })?;
            let found = parse(&found)?;
            let uid = found["metadata"]["uid"].as_str().unwrap_or_default();
            let uid = parse_uuid(uid).map_err(|e| format!("the {kind}'s uid is {e}"))?;
            eprintln!("deleting it; to send this delete again: {again} {uid}");
            uid
        }
    };
    delete(c, &format!("{path}?uid={uid}")).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// What a later version of the API answers is sent back as it was read, not taken away.
    #[test]
    fn a_limit_this_client_does_not_know_is_kept() {
        let limits = Limits {
            max_vcpus: Some(Limit(Some(8))),
            max_memory_mib: None,
            max_volume_gib: Some(Limit(None)),
            project_images: None,
            external_networks: None,
            replace: false,
        };
        let mut spec = json!({
            "compute": {"max_instance": {"vcpus": 2, "gpus": 1}, "regions": ["a"]},
            "storage": {"max_volume_gib": 5, "tiers": 2},
            "later": {"x": true},
        });
        limits.set(&mut spec);
        let want = json!({
            "compute": {"max_instance": {"vcpus": 8, "gpus": 1}, "regions": ["a"]},
            "storage": {"max_volume_gib": null, "tiers": 2},
            "later": {"x": true},
        });
        assert_eq!(spec, want);
    }
}
