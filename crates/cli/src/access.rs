//! `torngat access` and `torngat role`: who has which role on an organization, a folder or a
//! project, and what the roles hold, those that an organization makes for itself too.

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::condition::NewCondition;
use torngat_api::iam::{
    AccountOwner, AccountRef, Identity, Node, Principal, RoleBindingError, RoleName,
};
use torngat_api::identity::Groups;
use torngat_api::troubleshoot::TroubleshootPolicyRequest;
use torngat_api::whoami::WhoAmI;

use crate::Cli;
use crate::access_request::{self, RequestCmd};
use crate::common::{
    RMW_TRIES, answer, encode, list_all, org_and_project, parse, parse_name, print, print_json,
    project_path, say_of_variable, show_items, show_list,
};
use crate::eligible::{self, EligibleCmd};
use crate::group;
use crate::http::Client;
use crate::members::confirm;
use crate::output;
use crate::session::whoami_path;
use crate::tenancy::{FolderName, parse_folder};
use crate::user;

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
    pub(crate) fn path(&self, cli: &Cli) -> Result<String, String> {
        let Some(org) = &self.org else {
            return project_path(cli.project.as_deref())
                .map_err(|e| format!("{e}, or --org ORG for the organization itself"));
        };
        if cli.project_typed {
            return Err("give --org or --project, not both".into());
        }
        Ok(format!("/v1/orgs/{org}"))
    }

    /// The organization or the project, as [`On::path`] takes it.
    pub(crate) fn node(&self, cli: &Cli) -> Result<Node, String> {
        self.path(cli)?;
        if let Some(org) = self.org.clone() {
            return Ok(Node::Organization { org });
        }
        let named = cli.project.as_deref().and_then(org_and_project);
        let (org, project) = named.ok_or("--project must be ORG/PROJECT, with valid names")?;
        Ok(Node::Project { org, project })
    }

    /// Whether the place is the project of the environment, which the command line does not show.
    pub(crate) fn of_variable(&self, cli: &Cli) -> bool {
        self.org.is_none() && !cli.project_typed
    }

    /// [`On::path`], for what empties the place: refused when it is not on the command line. The
    /// project of the environment may be another than the one that is meant.
    pub(crate) fn typed_path(&self, cli: &Cli) -> Result<String, String> {
        if self.of_variable(cli) {
            return Err(
                "give --org ORG or --project ORG/PROJECT on the command line (TORNGAT_PROJECT is \
                 not enough for this): nothing was done"
                    .into(),
            );
        }
        self.path(cli)
    }
}

/// Where a role is given, or asked for: [`On`], or a folder.
#[derive(Args, Debug)]
pub(crate) struct Where {
    #[command(flatten)]
    on: On,
    /// A folder, and so every folder and project in it
    #[arg(long, value_name = "ORG/FOLDER", value_parser = parse_folder)]
    folder: Option<FolderName>,
}

impl Where {
    fn path(&self, cli: &Cli) -> Result<String, String> {
        match &self.folder {
            None if self.on.org.is_none() => {
                (self.on.path(cli)).map_err(|e| format!("{e}, or --folder ORG/FOLDER for a folder"))
            }
            None => self.on.path(cli),
            Some(_) if self.on.org.is_some() || cli.project_typed => {
                Err("give one of --org, --folder and --project".into())
            }
            Some(folder) => Ok(folder.path()),
        }
    }

    /// The organization, the folder or the project, as [`Where::path`] takes it.
    pub(crate) fn node(&self, cli: &Cli) -> Result<Node, String> {
        self.path(cli)?;
        match &self.folder {
            None => self.on.node(cli),
            Some(folder) => Ok(folder.node()),
        }
    }

    /// [`On::of_variable`].
    fn of_variable(&self, cli: &Cli) -> bool {
        self.folder.is_none() && self.on.of_variable(cli)
    }
}

/// The condition of a role that is given, or of a deny rule.
#[derive(Args, Debug)]
pub(crate) struct Under {
    /// A formula in CEL, asked at each request, on the tags of the organization or the project and on the
    /// time: "resource.tags['env'] == 'dev' && request.time < timestamp('2027-03-01T00:00:00Z')". A role is
    /// given only while it is true, a deny rule refuses unless it is false
    #[arg(long, value_name = "FORMULA")]
    condition: Option<String>,
    /// A name for the condition, which decides nothing
    #[arg(long, value_name = "TITLE", requires = "condition")]
    condition_title: Option<String>,
}

impl Under {
    pub(crate) fn asked(&self) -> Result<Option<NewCondition>, String> {
        let asked = self.condition.clone().map(|formula| NewCondition {
            title: self.condition_title.clone().unwrap_or_default(),
            formula,
        });
        let checked = asked.as_ref().map_or(Ok(()), NewCondition::validate);
        checked.map_err(|e| e.to_string())?;
        Ok(asked)
    }
}

/// The service account of the full name `s`, as [`AccountOwner::full_name`] writes it. One of another
/// owner is read too: the server says why it is given no role there.
fn account_named(s: &str) -> Option<AccountRef> {
    let (owner, account) = s.split_once("/serviceAccounts/")?;
    let name = |s: &str| Name::new(s).ok();
    let platform = AccountOwner::Platform {};
    let owner = match owner.split('/').collect::<Vec<_>>()[..] {
        [_] if owner == platform.node().to_string() => platform,
        ["orgs", org] => AccountOwner::Organization { org: name(org)? },
        ["orgs", org, "projects", project] => AccountOwner::Project {
            org: name(org)?,
            project: name(project)?,
        },
        _ => return None,
    };
    Some(AccountRef {
        owner,
        account: name(account)?,
        account_uid: None,
    })
}

/// `user:PROVIDER/ID`, `group:PROVIDER/ID`, or a service account by its full name. `ORG:` before the
/// provider is another organization, whose people they are. The identifier is all that follows the first
/// `/`: it can hold anything.
pub(crate) fn parse_principal(s: &str) -> Result<Principal, &'static str> {
    const FORM: &str = "user:PROVIDER/ID, group:PROVIDER/ID or orgs/ORG/serviceAccounts/ACCOUNT, \
                        and user:ORG:PROVIDER/ID or group:ORG:PROVIDER/ID of another organization";
    if let Some(account) = account_named(s) {
        return Ok(Principal::ServiceAccount(account));
    }
    let (kind, who) = s.split_once(':').ok_or(FORM)?;
    let (provider, id) = who.split_once('/').ok_or(FORM)?;
    if id.is_empty() {
        return Err(FORM);
    }
    let (organization, provider) = match provider.split_once(':') {
        Some((org, provider)) => (Some(Name::new(org).map_err(|_| FORM)?), provider),
        None => (None, provider),
    };
    let who = Identity {
        organization,
        organization_uid: None,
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

/// Whom can be asked about: also the platform's support, whom nobody gives a role by its name.
fn parse_asked(s: &str) -> Result<Principal, &'static str> {
    match s {
        "platform_support" => Ok(Principal::PlatformSupport {}),
        s => parse_principal(s),
    }
}

pub(crate) fn parse_role(s: &str) -> Result<RoleName, RoleBindingError> {
    RoleName::new(s)
}

/// `ORG/ROLE`: the path of a role that the organization `ORG` made.
fn parse_own_role(s: &str) -> Result<String, &'static str> {
    let (org, role) = org_and_project(s).ok_or("ORG/ROLE, with valid names")?;
    Ok(format!("/v1/orgs/{org}/roles/{role}"))
}

/// The path of a predefined role, `ROLE`, or of `ORG/ROLE`.
fn parse_any_role(s: &str) -> Result<String, String> {
    if s.contains('/') {
        return Ok(parse_own_role(s)?);
    }
    let role = parse_role(s).map_err(|e| e.to_string())?;
    Ok(format!("/v1/roles/{role}"))
}

/// A text of the shape of a permission's name; the server says whether there is one. So a line of a
/// key pasted here is refused, and not sent.
pub(crate) fn parse_permission(s: &str) -> Result<String, &'static str> {
    let part = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric());
    if s.len() > 100 || !s.contains('.') || !s.split('.').all(part) {
        return Err("a permission, such as compute.instances.get");
    }
    Ok(s.to_owned())
}

/// The permissions that a change leaves in a role.
#[derive(Args, Debug)]
pub(crate) struct Change {
    /// All that it holds from now on, in the place of what it holds; repeated or with commas
    #[arg(
        long = "permission",
        value_delimiter = ',',
        value_parser = parse_permission,
        conflicts_with_all = ["add", "remove"],
    )]
    permissions: Vec<String>,
    /// A permission to add; repeated or with commas
    #[arg(long, value_delimiter = ',', value_parser = parse_permission)]
    add: Vec<String>,
    /// A permission to take out; repeated or with commas
    #[arg(long, value_delimiter = ',', value_parser = parse_permission)]
    remove: Vec<String>,
}

impl Change {
    /// The list to send for the role `found`, and what it leaves out as this version sets it aside.
    fn of(&self, found: &Value) -> Result<(Vec<String>, Vec<String>), String> {
        let listed = |field: &str| {
            let names = found[field].as_array().into_iter().flatten();
            let names = names.filter_map(Value::as_str).map(str::to_owned);
            names.collect::<Vec<_>>()
        };
        if found["unreadable"] == true {
            return Err("this role cannot be read: delete it and make it again".into());
        }
        let (mut holds, aside) = (listed("permissions"), listed("inactive_permissions"));
        for name in &self.remove {
            if !holds.contains(name) && !aside.contains(name) {
                return Err(format!("the role does not hold {name}"));
            }
        }
        holds.retain(|held| !self.remove.contains(held));
        for name in &self.add {
            if !holds.contains(name) {
                holds.push(name.clone());
            }
        }
        Ok((holds, aside))
    }
}

/// `refused`, with the name of the permission that it tells by its place in the list `sent`.
fn with_name(refused: String, sent: &[String]) -> String {
    let at = refused.split_once("permissions[").and_then(|(_, rest)| {
        let (at, _) = rest.split_once(']')?;
        sent.get(at.parse::<usize>().ok()?)
    });
    match at {
        Some(name) => format!("{refused}: {name}"),
        None => refused,
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum AccessCmd {
    /// Who has which role
    List {
        #[command(flatten)]
        on: Where,
        /// For a project or a folder: those given on its organization and on each folder that it is in too,
        /// which count in it
        #[arg(long)]
        inherited: bool,
        /// Only those that give this role: the predefined one of the name, without --role-owner. For
        /// a project or a folder, those given on it alone; with --inherited, all who have the role in it
        #[arg(long, value_parser = parse_role)]
        role: Option<RoleName>,
        /// With --role, for one that the organization made itself: `organization`
        #[arg(long, value_parser = ["organization"], requires = "role")]
        role_owner: Option<String>,
    },
    /// Give a role to a user, a group or a service account. You can only give a role of which you
    /// hold everything
    Grant {
        /// A role, as `torngat role list` names it
        #[arg(value_parser = parse_role)]
        role: RoleName,
        /// For a role that the organization made itself: `organization`. Without it the predefined
        /// role of that name is given
        #[arg(long, value_parser = ["organization"])]
        role_owner: Option<String>,
        /// user:PROVIDER/ID or group:PROVIDER/ID, with the identifier exactly as the identity
        /// provider gives it: never an e-mail address or a display name for a user. A local user of the
        /// organization: user:local/NAME, and a group of them: group:local/NAME, or the uid in the
        /// name's place. Of another organization, once both agreed that its people may come:
        /// user:ORG:PROVIDER/ID or group:ORG:PROVIDER/ID, with the name of its provider. A service
        /// account of the organization: orgs/ORG/serviceAccounts/ACCOUNT, as `torngat access list`
        /// shows it
        #[arg(value_parser = parse_principal)]
        principal: Principal,
        #[command(flatten)]
        on: Where,
        #[command(flatten)]
        under: Under,
        /// Confirm without a terminal, for a group of a provider that names groups by a name: the
        /// provider's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// Why somebody has a permission in a place, or does not. For an administrator or an auditor of the
    /// organization
    Troubleshoot {
        /// user:PROVIDER/ID or orgs/ORG/serviceAccounts/ACCOUNT, as `torngat access list` shows them. A local
        /// user is user:local/NAME, and the platform's support is `platform_support`
        #[arg(long, value_parser = parse_asked)]
        principal: Principal,
        /// The permission, as a refusal names it: compute.instances.create
        #[arg(long, value_parser = parse_permission)]
        permission: String,
        #[command(flatten)]
        on: Where,
        /// A group that the user is in, by its identifier at the provider; repeated. Only the user's own
        /// sign-in says them, so without it the answer can be that it depends on their groups
        #[arg(long = "group", value_name = "ID")]
        groups: Vec<String>,
        /// The user is in no group: only for one whose `torngat whoami` shows an empty list of groups. Where it
        /// shows `null`, their sign-in does not say them, and a deny rule about a group can hold for them:
        /// leave out both options
        #[arg(long, conflicts_with = "groups")]
        no_groups: bool,
    },
    /// Who may ask for a role for a time, and who approves it
    #[command(subcommand)]
    Eligible(EligibleCmd),
    /// Requests for a role for a time, by an eligibility
    #[command(subcommand)]
    Request(RequestCmd),
    /// Take a role back
    Revoke {
        /// The ID that `torngat access list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: Where,
        /// Confirm without a terminal, for the last `admin` of the organization when it is yours: the
        /// organization's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum RoleCmd {
    /// The roles that can be given
    List {
        /// Those of an organization: its own, and the predefined ones that can be given there
        #[arg(long, value_parser = parse_name)]
        org: Option<Name>,
        /// With --org: only the roles that hold this permission
        #[arg(long, value_parser = parse_permission, requires = "org")]
        permission: Option<String>,
    },
    /// What a role holds
    #[command(visible_alias = "show")]
    Get {
        /// A predefined role, or ORG/ROLE for one of an organization
        #[arg(value_name = "ROLE", value_parser = parse_any_role)]
        path: String,
    },
    /// Make a role for your organization, of permissions that you hold on it yourself
    Create {
        /// ORG/ROLE
        #[arg(value_name = "ORG/ROLE", value_parser = parse_own_role)]
        path: String,
        /// A permission, as `torngat role show ORG/admin` lists them; repeated or with commas
        #[arg(
            long = "permission",
            value_delimiter = ',',
            value_parser = parse_permission,
            required = true,
        )]
        permissions: Vec<String>,
        /// A name for people
        #[arg(long, default_value = "")]
        title: String,
        /// What it is for. Everyone in the organization can read it
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Change a role of your organization, for everyone who has it, at once
    Update {
        /// ORG/ROLE
        #[arg(value_name = "ORG/ROLE", value_parser = parse_own_role)]
        path: String,
        /// Empty clears it
        #[arg(long)]
        title: Option<String>,
        /// Empty clears it
        #[arg(long)]
        description: Option<String>,
        #[command(flatten)]
        change: Change,
    },
    /// Delete a role of your organization. Refused while somebody has it
    Delete {
        /// ORG/ROLE
        #[arg(value_name = "ORG/ROLE", value_parser = parse_own_role)]
        path: String,
    },
}

/// The predefined role that can do everything.
pub(crate) const ADMIN: &str = "admin";

/// How many role bindings make a user or a group administrator of the organization; `None` when the
/// server could not tell whether one of them counts. One with a condition does not: it can stop giving
/// its role with nobody left to change it. Nor does one for people of another organization: they
/// come only while that one lets them.
fn administrators(bindings: &[Value]) -> Option<usize> {
    let ones = bindings.iter().filter(|b| is_administrator(b));
    let counts: Option<Vec<_>> = ones.map(applies).collect();
    Some(counts?.into_iter().filter(|counts| *counts).count())
}

/// Whether the role binding `b` on an organization makes one, if it counts.
fn is_administrator(b: &Value) -> bool {
    let principal = &b["spec"]["principal"];
    b["spec"]["role"] == ADMIN
        && b["spec"]["role_owner"].is_null()
        && b["spec"]["condition"].is_null()
        && principal["organization"].is_null()
        && matches!(principal["kind"].as_str(), Some("user" | "group"))
}

/// Whether it counts, if that is known.
fn applies(b: &Value) -> Option<bool> {
    b["status"]["applies"].as_bool()
}

/// Whether `principal`, of `org`, is `who`, or a group that they are in or may be in.
fn is_theirs(principal: &Value, org: &Name, who: &WhoAmI) -> bool {
    let WhoAmI::User {
        organization,
        provider,
        subject,
        groups,
        ..
    } = who
    else {
        return false;
    };
    let id = principal["id"].as_str().unwrap_or_default();
    let named = match (principal["kind"].as_str(), groups) {
        (Some("group"), Groups::Stated(groups)) => groups.iter().any(|g| g == id),
        (Some("group"), Groups::NotStated) => true,
        _ => id == subject,
    };
    organization.as_ref() == Some(org) && principal["provider"] == provider.as_str() && named
}

/// Asks before somebody takes their own role away when no other role binding makes an administrator of
/// `org`: they could not undo it. `path` is the role binding's. Nothing is asked of who may not see it.
async fn ask_of_own_last(
    c: &Client,
    org: &Name,
    path: &str,
    confirmed: Option<&Name>,
) -> Result<(), String> {
    let one = match c.request("GET", path, None).await {
        Ok(found) => parse(&found)?,
        // The removal says so itself.
        Err(e) if matches!(e.status, 403 | 404) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !is_administrator(&one) || applies(&one) == Some(false) {
        return Ok(());
    }
    let who = c.request("GET", &whoami_path(org), None).await?;
    let who = serde_json::from_slice(&who).map_err(|e| format!("whoami: {e}"))?;
    if !is_theirs(&one["spec"]["principal"], org, &who) {
        return Ok(());
    }
    let all = list_all(c, &format!("/v1/orgs/{org}/roleBindings")).await?;
    let mut others = all
        .iter()
        .filter(|b| b["metadata"]["uid"] != one["metadata"]["uid"]);
    if others.any(|b| is_administrator(b) && applies(b) == Some(true)) {
        return Ok(());
    }
    eprintln!(
        "This role is yours, and no other makes anybody admin of {org} for good: you may not be able to \
         give it back to yourself. The organization's emergency account can, if somebody has a passkey \
         of it."
    );
    confirm(("organization", org), confirmed)
}

/// Says when an organization can lose its last administrator with one sign-in, or has none, and who can help
/// then. Never a refusal, and nothing is said to who may not list its roles.
pub(crate) async fn warn_of_few(c: &Client, org: &Name) {
    let Ok(bindings) = list_all(c, &format!("/v1/orgs/{org}/roleBindings")).await else {
        return;
    };
    let (has, can) = match administrators(&bindings) {
        Some(0) => ("no administrator for good:", "give the role back"),
        Some(1) => (
            "one administrator; if that sign-in is lost,",
            "restore access",
        ),
        _ => return,
    };
    let path = format!("/v1/orgs/{org}/emergency");
    let account = c.request("GET", &path, None).await;
    let account = account.ok().and_then(|a| parse(&a).ok());
    let by = match account.as_ref().and_then(|a| a["state"].as_str()) {
        Some("open") => "its emergency account",
        Some(_) => "only the platform's operator",
        None => "its emergency account, if it opens, or the platform's operator",
    };
    eprintln!("warning: this organization has {has} {by} can {can}");
}

/// Says why nobody was found, when the role asked for can be one of the organization's own.
fn note_of_owner(nobody: bool) {
    if nobody {
        eprintln!(
            "note: only the predefined role of that name was looked for; for one that the \
             organization made itself, add --role-owner organization"
        );
    }
}

/// Whether the provider `provider` of `org` names groups by a name, that another group can have
/// later. No, with a note, for who may not see it. Nor does `local`, which stands for the organization's local users
/// and is no provider that there is a record of: a group of them is named by its uid.
pub(crate) async fn names_groups_by_name(
    c: &Client,
    org: &str,
    provider: &Name,
) -> Result<bool, String> {
    if provider.as_str() == "local" {
        return Ok(false);
    }
    let path = format!("/v1/orgs/{org}/identityProviders/{provider}");
    match c.request("GET", &path, None).await {
        Ok(found) => Ok(parse(&found)?["spec"]["groups_are_names"] == true),
        Err(e) if e.status == 403 => {
            eprintln!("note: you may not see whether this provider names groups by a name");
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// Who decides who is in a group of the organization `home`.
fn note_of_their_group(home: &Name, provider: &Name) -> String {
    let who = if provider.as_str() == "local" {
        format!("an admin of {home} can put any of its local users in it")
    } else {
        format!("whoever runs its identity provider {provider} can put anyone in it")
    };
    format!("note: who is in this group is for {home} to say, not for you: {who}")
}

/// Asks before a role is given to a group that its provider names by a name.
async fn ask_of_group(
    c: &Client,
    path: &str,
    who: &Identity,
    confirmed: Option<&Name>,
) -> Result<(), String> {
    if let Some(home) = &who.organization {
        eprintln!("{}", note_of_their_group(home, &who.provider));
        return Ok(());
    }
    let org = path.split('/').nth(3).unwrap_or_default();
    if !names_groups_by_name(c, org, &who.provider).await? {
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
        AccessCmd::List {
            on,
            inherited,
            role,
            role_owner,
        } => {
            let path = on.path(cli)?;
            if !inherited {
                let mut path = format!("{path}/roleBindings");
                if let Some(role) = role {
                    path += &format!("?role={role}");
                }
                if let Some(owner) = role_owner {
                    path += &format!("&role_owner={owner}");
                }
                let bindings = list_all(c, &path).await?;
                note_of_owner(role.is_some() && role_owner.is_none() && bindings.is_empty());
                show_items(cli, bindings, &output::ROLE_BINDINGS);
                return Ok(());
            }
            let mut policy = parse(&c.request("GET", &format!("{path}/policy"), None).await?)?;
            if let (Some(role), Some(bindings)) = (role, policy["bindings"].as_array_mut()) {
                bindings.retain(|b| {
                    let owner = b["spec"]["role_owner"].as_str();
                    b["spec"]["role"] == role.as_str() && owner == role_owner.as_deref()
                });
                note_of_owner(role_owner.is_none() && bindings.is_empty());
            }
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
                    "note: roles given above, on the organization or a folder, can be there and are not \
                     shown: you may not list them"
                );
            }
            Ok(())
        }
        AccessCmd::Grant {
            role,
            role_owner,
            principal,
            on,
            under,
            confirm,
        } => {
            let path = on.path(cli)?;
            let condition = under.asked()?;
            if let Principal::Group(who) = principal {
                ask_of_group(c, &path, who, confirm.as_ref()).await?;
            }
            let mut principal = principal.clone();
            let node = on.node(cli)?;
            match &mut principal {
                Principal::User(who) => user::by_uid(c, node.org(), who).await?,
                Principal::Group(who) => group::by_uid(c, node.org(), who).await?,
                _ => {}
            }
            let roles = format!("{path}/roleBindings");
            let mut body = json!({"spec": {"role": role, "principal": principal}});
            if let Some(owner) = role_owner {
                body["spec"]["role_owner"] = json!(owner);
            }
            if let Some(condition) = condition {
                body["spec"]["condition"] = json!(condition);
            }
            if let (ADMIN, None, Principal::User(who) | Principal::Group(who), Some(org)) =
                (role.as_str(), role_owner, &principal, &on.on.org)
            {
                let gets = "becomes administrator";
                user::warn_of_codes(c, org, "role", &[(who, gets)]).await;
            }
            let body = body.to_string().into_bytes();
            answer(&c.request("POST", &roles, Some(body)).await?);
            if let Some(org) = &on.on.org {
                warn_of_few(c, org).await;
            }
            Ok(())
        }
        AccessCmd::Troubleshoot {
            principal,
            permission,
            on,
            groups,
            no_groups,
        } => {
            let node = on.node(cli)?;
            let org = node.org().ok_or("give a place in an organization")?;
            let mut principal = principal.clone();
            if let Principal::User(who) = &mut principal {
                user::by_uid(c, Some(org), who).await?;
            }
            let asked = TroubleshootPolicyRequest {
                principal,
                permission: permission.clone(),
                groups: (*no_groups || !groups.is_empty()).then(|| groups.clone()),
                node: node.clone(),
            };
            asked.validate_in(org).map_err(|e| e.to_string())?;
            let path = format!("/v1/orgs/{org}/policy:troubleshoot");
            let told = c.request("POST", &path, Some(bytes(&json!(asked)))).await?;
            let told = parse(&told)?;
            if cli.output == Some(crate::Format::Json) {
                print_json(&told);
                return Ok(());
            }
            let told = serde_json::from_value(told).map_err(|e| format!("the answer: {e}"))?;
            print(&output::troubleshot(&asked, &told));
            Ok(())
        }
        AccessCmd::Eligible(cmd) => eligible::run(c, cli, cmd).await,
        AccessCmd::Request(cmd) => access_request::run(c, cli, cmd).await,
        AccessCmd::Revoke { id, on, confirm } => {
            let roles = format!("{}/roleBindings", on.path(cli)?);
            let path = format!("{roles}/{}", encode(id));
            if on.of_variable(cli) {
                say_of_variable("deleting", &path);
            }
            if let Some(org) = &on.on.org {
                ask_of_own_last(c, org, &path, confirm.as_ref()).await?;
            }
            answer(&c.request("DELETE", &path, None).await?);
            if let Some(org) = &on.on.org {
                warn_of_few(c, org).await;
            }
            Ok(())
        }
    }
}

pub(crate) async fn role(c: &Client, cli: &Cli, cmd: &RoleCmd) -> Result<(), String> {
    match cmd {
        RoleCmd::List { org, permission } => {
            let mut path = match org {
                Some(org) => format!("/v1/orgs/{org}/roles"),
                None => "/v1/roles".into(),
            };
            if let Some(permission) = permission {
                path += &format!("?permission={permission}");
            }
            show_list(c, cli, &path, &output::ACCESS_ROLES).await
        }
        RoleCmd::Get { path } => {
            print_json(&parse(&c.request("GET", path, None).await?)?);
            Ok(())
        }
        RoleCmd::Create {
            path,
            permissions,
            title,
            description,
        } => {
            let (all, id) = path.rsplit_once('/').ok_or("no role is named")?;
            let body = json!({
                "title": title, "description": description, "permissions": permissions,
            });
            let path = format!("{all}?role_id={id}");
            let made = c.request("POST", &path, Some(bytes(&body))).await;
            answer(&made.map_err(|e| with_name(e.into(), permissions))?);
            Ok(())
        }
        RoleCmd::Update {
            path,
            title,
            description,
            change,
        } => {
            let mut body = json!({});
            for (field, text) in [("title", title), ("description", description)] {
                if let Some(text) = text {
                    body[field] = json!(text);
                }
            }
            update_role(c, path, body, change).await
        }
        RoleCmd::Delete { path } => {
            answer(&c.request("DELETE", path, None).await?);
            Ok(())
        }
    }
}

fn bytes(body: &Value) -> Vec<u8> {
    body.to_string().into_bytes()
}

/// Sends `body` with the permissions that `change` leaves. What it adds or takes out is of the role
/// as it was read, whose etag is sent; read again if someone else changed it meanwhile (`409`), but
/// not if it is another role of the name by then: the change was meant for the one read first.
async fn update_role(
    c: &Client,
    path: &str,
    mut body: Value,
    change: &Change,
) -> Result<(), String> {
    let of_it = !(change.add.is_empty() && change.remove.is_empty());
    let mut sent = change.permissions.clone();
    if !sent.is_empty() {
        body["permissions"] = json!(sent);
    } else if !of_it && body == json!({}) {
        return Err(
            "nothing to change: give --title, --description, --permission, --add or \
                    --remove"
                .into(),
        );
    }
    let mut aside = Vec::new();
    let mut first: Option<Value> = None;
    let mut left = if of_it { RMW_TRIES } else { 1 };
    loop {
        left -= 1;
        if of_it {
            let found = parse(&c.request("GET", path, None).await?)?;
            if found["owner"].is_null() {
                return Err("this is a predefined role, which nobody changes".into());
            }
            if *first.get_or_insert_with(|| found["uid"].clone()) != found["uid"] {
                return Err(
                    "this role was deleted and made again meanwhile: nothing was changed".into(),
                );
            }
            (sent, aside) = change.of(&found)?;
            body["permissions"] = json!(sent);
            body["etag"] = found["etag"].clone();
        }
        match c.request("PATCH", path, Some(bytes(&body))).await {
            Ok(changed) => {
                answer(&changed);
                if !aside.is_empty() {
                    eprintln!(
                        "note: these permissions gave nothing in this version and were taken out: {}",
                        output::one_line(&aside.join(", "))
                    );
                }
                return Ok(());
            }
            Err(e) if e.status == 409 && left > 0 => {}
            Err(e) => return Err(with_name(e.into(), &sent)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A condition is sent as it was typed, with an empty title when none was; one that the server would
    /// refuse without reading it as CEL is refused here, and a title is nothing without a formula.
    #[test]
    fn a_condition_is_asked_for_as_it_was_typed() {
        #[derive(clap::Parser)]
        struct Typed {
            #[command(flatten)]
            under: Under,
        }
        let asked = |args: &[&str]| {
            let args = ["x"].iter().chain(args);
            let typed = <Typed as clap::Parser>::try_parse_from(args);
            typed.map_err(|e| e.to_string())?.under.asked()
        };
        assert_eq!(asked(&[]), Ok(None));
        let formula = "resource.tags['env'] == 'dev'";
        let got = asked(&["--condition", formula]).unwrap();
        assert_eq!(json!(got), json!({"title": "", "formula": formula}));
        let got = asked(&["--condition", formula, "--condition-title", "Dev"]).unwrap();
        assert_eq!(json!(got), json!({"title": "Dev", "formula": formula}));
        assert!(asked(&["--condition-title", "Dev"]).is_err());
        let why = asked(&["--condition", "a\n|| b"]).unwrap_err();
        assert!(why.contains("one line"), "{why}");
    }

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
        // Of another organization, as `torngat access list` shows it too.
        for kind in ["user", "group"] {
            let theirs = parse_principal(&format!("{kind}:partner:corp/a:b/c")).unwrap();
            let want =
                json!({"kind": kind, "organization": "partner", "provider": "corp", "id": "a:b/c"});
            assert_eq!(json!(theirs), want);
        }
        for bad in [
            "user::corp/a",
            "user:partner:/a",
            "user:a:b:corp/a",
            "user:partner:corp",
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

    /// An account is written as it is shown everywhere, its owner in the name.
    #[test]
    fn an_account_is_given_a_role_by_its_full_name() {
        for name in [
            "platform/serviceAccounts/app",
            "orgs/acme/serviceAccounts/app",
            "orgs/acme/projects/dev/serviceAccounts/app",
        ] {
            let Ok(Principal::ServiceAccount(read)) = parse_principal(name) else {
                unreachable!("{name}")
            };
            assert_eq!(read.owner.full_name(&read.account), name);
            assert_eq!(read.account_uid, None);
        }
        for bad in [
            "acme/app",
            "acme/serviceAccounts/app",
            "/v1/orgs/acme/serviceAccounts/app",
            "orgs/acme/serviceAccounts/",
            "orgs/acme/serviceAccounts/app/keys",
            "orgs/Acme/serviceAccounts/app",
            "orgs/acme/projects/serviceAccounts/app",
        ] {
            assert!(parse_principal(bad).is_err(), "{bad}");
        }
        // A person's identifier can hold the same words.
        let ann = parse_principal("user:corp/x/serviceAccounts/app").unwrap();
        assert!(matches!(ann, Principal::User(who) if who.id == "x/serviceAccounts/app"));
    }

    /// What is added and taken out is of what the role holds; a mistyped name to take out is told, and
    /// what this version sets aside goes, as it cannot be sent.
    #[test]
    fn a_change_of_a_role_s_permissions() {
        let change = |add: &[&str], remove: &[&str]| Change {
            permissions: Vec::new(),
            add: add.iter().map(|s| (*s).into()).collect(),
            remove: remove.iter().map(|s| (*s).into()).collect(),
        };
        let found = json!({"permissions": ["a", "b"], "inactive_permissions": ["old"]});
        let of = |add: &[&str], remove: &[&str]| change(add, remove).of(&found).unwrap();
        let old = vec!["old".to_owned()];
        assert_eq!(
            of(&["c", "a"], &["b"]),
            (vec!["a".into(), "c".into()], old.clone())
        );
        assert_eq!(of(&[], &["old"]), (vec!["a".into(), "b".into()], old));
        let why = change(&[], &["B"]).of(&found).unwrap_err();
        assert!(why.contains("does not hold B"), "{why}");
        let damaged = json!({"unreadable": true, "permissions": []});
        assert!(change(&["a"], &[]).of(&damaged).is_err());
    }

    #[test]
    fn a_permission_has_the_shape_of_one() {
        for good in ["compute.instances.get", "iam.roleBindings.create"] {
            assert_eq!(parse_permission(good).unwrap(), good);
        }
        let long = format!("a.{}", "b".repeat(100));
        for bad in ["", "compute", "a..b", ".a", "a.b ", "a.b/c", "a.b?c", &long] {
            assert!(parse_permission(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_refused_permission_is_named() {
        let sent = ["a".to_owned(), "b".to_owned()];
        let told = with_name("permissions[1]: no such permission".into(), &sent);
        assert_eq!(told, "permissions[1]: no such permission: b");
        for other in ["permissions[2]: x", "permissions[x", "another"] {
            assert_eq!(with_name(other.into(), &sent), other);
        }
    }

    #[test]
    fn who_fills_a_group_of_another_organization_is_said() {
        let note = |provider: &str| {
            note_of_their_group(
                &Name::new("partner").unwrap(),
                &Name::new(provider).unwrap(),
            )
        };
        let start = "note: who is in this group is for partner to say, not for you: ";
        assert_eq!(
            note("corp"),
            format!("{start}whoever runs its identity provider corp can put anyone in it")
        );
        assert_eq!(
            note("local"),
            format!("{start}an admin of partner can put any of its local users in it")
        );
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
        let guest = |kind| {
            let mut guest = admin(kind, true);
            guest["spec"]["principal"]["organization"] = json!("partner");
            guest
        };
        let others = [
            guest("user"),
            guest("group"),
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
        // Nor is it of one with a condition, which is no administrator whatever that says.
        both[1]["spec"]["condition"] = json!({"title": "", "formula": "true", "tags": []});
        assert_eq!(administrators(&both), Some(1));
        both[1]["status"] = json!({"applies": true});
        assert_eq!(administrators(&both), Some(1));
    }
}
