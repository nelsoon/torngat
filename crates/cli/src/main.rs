//! `torngat`: a command-line client for the Torngat API.

mod access;
mod access_request;
mod admin;
mod backup;
mod catalog;
mod common;
mod compute;
mod custom_constraint;
mod deny_rule;
mod eligible;
mod external;
mod group;
mod http;
mod input;
mod issuer;
mod login;
mod login_file;
mod members;
mod moves;
mod network;
mod nodes;
mod operation;
mod output;
mod placement;
mod provider;
mod quota;
mod service_account;
mod session;
mod settings;
mod storage;
mod support;
mod suspension;
mod tag;
mod tenancy;
mod upload;
mod user;

use std::path::PathBuf;
use std::process::ExitCode;

use std::fmt::Write as _;

use ::http::header::CONTENT_TYPE;
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::admin::{AdminKeyEntry, AdminKeyList};

use access::{AccessCmd, RoleCmd};
use admin::{
    ADMIN_KEYS, AdminKeyCmd, admin_keys, admin_keys_rows, new_admin_key, remove_key_path,
    replace_admin_key, trust,
};
use backup::BackupCmd;
use catalog::CatalogCmd;
use common::{
    HOST_NETWORK, IMAGE, INSTANCE, NETWORK, NODE, NODE_REGISTRATION, PLATFORM_IMAGE, POOL,
    PROVIDER_NETWORK, Read, VOLUME, VOLUME_TYPE, answer, ca_file, config_file, create, crud,
    key_file, org_and_project, parse, patch_read, patch_spec, print, print_json, read,
};
use compute::{ImageArgs, ImageCmd, InstanceCmd, image_body, instance_body, parse_ssh_keys};
use custom_constraint::CustomConstraintCmd;
use deny_rule::DenyRuleCmd;
use external::ExternalCmd;
use http::{Client, ClusterCa};
use input::{
    ARMOUR_REFUSED, PRIVATE_KEY_REFUSED, api_body, armoured, holds_private_key, path_arg,
    without_input,
};
use login::LoginArgs;
use members::{MemberCmd, cancel_force_remove, end_waits, force_compute, show_removals};
use network::{NetKind, NetworkArgs, NetworkCmd};
use nodes::{
    NodeCmd, label_map, labels_arg, member_address_note, placement_change, relabelled,
    removal_notes, renewal_token, role_notes,
};
use operation::OperationCmd;
use output::FileArg;
use placement::PlacementCmd;
use provider::ProviderCmd;
use quota::QuotaCmd;
use service_account::ServiceAccountCmd;
use session::{Chosen, Place};
use settings::{
    BOOT_SETTING, BootCmd, DefaultNodeRolesCmd, LevelCmd, NodeWritesCmd, StreamsCmd, cert_sha256,
    change_boot, change_signer, default_node_roles, level, node_writes, print_boot, signer_sha256,
    streams,
};
use storage::{PoolCmd, TypeCmd, VolumeCmd, pool_body, type_body, volume_body};
use suspension::SuspensionCmd;
use tag::TagCmd;
use tenancy::{FolderCmd, OrgCmd, ProjectCmd};

#[derive(Parser)]
#[command(
    name = "torngat",
    version = torngat_api::version::LONG,
    about = "Command-line client for the Torngat API"
)]
struct Cli {
    /// The customers' API (organizations' projects and what is in them; port 8443 on every
    /// controller): https://HOST:PORT. Several, comma-separated or the option given again: the
    /// API of each controller, tried in order while nothing was done at one: it cannot be reached,
    /// or answers 503 with Retry-After (no leader now), 429 (this address held back, or too many
    /// requests at once, of this key or in all) or 503 to a read (a controller that does not lead
    /// sends the request to the one that leads). A 503 to a change, or a change not answered, is the answer: it may have been made.
    /// The default is, with a session, the addresses it was made with; else the controller that this
    /// runs on
    #[arg(
        long,
        global = true,
        env = "TORNGAT_API",
        value_delimiter = ',',
        default_value = "https://127.0.0.1:8443"
    )]
    api: Vec<String>,
    /// The operators' API (nodes, pools, organizations, settings and all else of the platform; port
    /// 8444 on every controller and standby controller): https://HOST:PORT, one or several as
    /// --api. Default: the hosts of --api, each at port 8444, or 8081 for a loopback address (the
    /// controller's own loopback listener), whatever the port given there
    #[arg(
        long,
        global = true,
        env = "TORNGAT_PLATFORM_API",
        value_delimiter = ','
    )]
    platform_api: Vec<String>,
    /// The cluster CA certificate (PEM, that one alone) that the API is verified against, whatever
    /// its address: the customers' as api.torngat, the operators' as platform.torngat. Default:
    /// with a session, the one kept in it; else ~/.config/torngat/ca.pem if it exists (`torngat
    /// ca download` writes it), else the node's own copy, /var/lib/torngat/identity/ca.pem
    #[arg(long, global = true, env = "TORNGAT_CA_FILE", value_parser = path_arg())]
    ca_file: Option<PathBuf>,
    /// The key file (certificate and private key, PEM) of an administrator, made with `torngat
    /// admin-key new`, or of a service account (`torngat service-account key create`): the client
    /// proves this key to the API. An administrator's does nothing in a customer's organization.
    /// Default: ~/.config/torngat/admin.pem, for the operators' API alone, and not while a session is the
    /// current one
    #[arg(long, global = true, env = "TORNGAT_KEY_FILE", value_parser = path_arg())]
    key_file: Option<PathBuf>,
    /// The session to act with, by its name: a person's sign-in, or an impersonation
    /// (`torngat service-account impersonate`), in place of a key file. An option goes before a variable,
    /// of --key-file and this; both as options, or both as variables, are refused. Default: the current
    /// one (`torngat org switch`), else the one session there is, but not for the operators' API if there is a
    /// key file
    #[arg(long, global = true, env = "TORNGAT_SESSION", value_parser = common::parse_name)]
    session: Option<torngat_api::Name>,
    /// Whether --key-file and --session were given as options, not by their variables.
    #[arg(skip)]
    key_option: bool,
    #[arg(skip)]
    session_option: bool,
    /// Which session is current, if one is.
    #[arg(skip)]
    current: Option<Result<session::Current, String>>,
    /// Whether --api was given, as an option or by its variable.
    #[arg(skip)]
    api_given: bool,
    /// Project for volumes, instances, images, networks and roles of a project, as ORG/PROJECT.
    #[arg(long, global = true, env = "TORNGAT_PROJECT")]
    project: Option<String>,
    /// Whether the project was given on the command line, not by its variable.
    #[arg(skip)]
    project_typed: bool,
    /// Output format (default: a table for lists, JSON for get).
    #[arg(short, long, global = true, value_enum)]
    output: Option<Format>,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// The API's addresses as given, the customers' and the operators'.
    fn apis(&self) -> http::Given<'_> {
        (&self.api, &self.platform_api)
    }

    /// The current session, where the command acts with it: neither another one nor a key file is given.
    fn acts_with(&self) -> Option<&Result<session::Current, String>> {
        let named = self.session.is_some() || self.key_file.is_some();
        self.current.as_ref().filter(|_| !named)
    }

    /// `ORG/PROJECT`, of the option or its variable. The variable may have been set before a switch: one that
    /// names another organization than the current session is refused.
    fn project(&self) -> Result<Option<&str>, String> {
        let named = self.project.as_deref();
        if let (false, Some(project)) = (self.project_typed, named)
            && let Some(Ok(current)) = self.acts_with()
            && let Some((org, _)) = org_and_project(project)
            && org != current.organization
        {
            return Err(format!(
                "TORNGAT_PROJECT names a project of {org}, and the current session is of {}: unset it, or \
                 type --project ORG/PROJECT. Nothing was sent",
                current.organization
            ));
        }
        Ok(named)
    }
}

/// Only the output format: the addresses, paths, project and command could hold key text pasted
/// by mistake (#257).
impl std::fmt::Debug for Cli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cli")
            .field("output", &self.output)
            .finish_non_exhaustive()
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Table,
    Json,
}

#[derive(Subcommand, Debug)]
enum CaCmd {
    /// Fetch the cluster CA certificate from the API at --api, then --platform-api if given (the
    /// first address that presents it) and keep it (in ~/.config/torngat/ca.pem, or --out) only if
    /// its fingerprint is the one given: the `CA:` line that `torngatd init` printed. Nothing else
    /// from that connection is used
    Download {
        /// The CA certificate's fingerprint, `sha256:<64 hex>`
        // A value that starts with `-` (a key file pasted by mistake) is taken as the value, which
        // the fingerprint check refuses without echoing it.
        #[arg(long, allow_hyphen_values = true)]
        ca_fingerprint: String,
        /// Where to write it (default ~/.config/torngat/ca.pem)
        #[arg(long, value_parser = path_arg())]
        out: Option<PathBuf>,
        /// Replace a file that holds another CA certificate (refused otherwise: a cluster made
        /// again has another CA)
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Organizations
    #[command(subcommand)]
    Org(OrgCmd),
    /// Folders of an organization, in which other folders are
    #[command(subcommand)]
    Folder(FolderCmd),
    /// Projects of an organization
    #[command(subcommand)]
    Project(ProjectCmd),
    /// Suspensions of an organization or a project: its changes are refused, and its instances are stopped
    /// unless the suspension lets them run
    #[command(subcommand)]
    Suspension(SuspensionCmd),
    /// Access to a customer's organization for the platform's support, when the customer approves it. For
    /// the operator
    #[command(subcommand)]
    Support(support::SupportCmd),
    /// How much organizations may have, and what they hold: instances, vCPUs, memory, volumes, storage,
    /// images, networks and projects. For the operator
    #[command(subcommand)]
    Quota(QuotaCmd),
    /// Identity providers of an organization, or of the platform (--platform), for signing in
    #[command(subcommand)]
    Provider(ProviderCmd),
    /// Who has which role on an organization (--org) or a project (--project)
    #[command(subcommand)]
    Access(AccessCmd),
    /// Deny rules of an organization: what nobody may do in it, whatever their roles
    #[command(subcommand)]
    DenyRule(DenyRuleCmd),
    /// Other organizations: whose people an organization lets in, and to whom it lets its own out
    #[command(subcommand)]
    ExternalOrg(ExternalCmd),
    /// Custom constraints of an organization: what may be made and changed in all its projects
    #[command(subcommand)]
    CustomConstraint(CustomConstraintCmd),
    /// Roles: what each holds and where it can be given
    #[command(subcommand)]
    Role(RoleCmd),
    /// Tags: the keys and values of an organization, attached to it (--org) or to a project (--project)
    #[command(subcommand)]
    Tag(TagCmd),
    /// Service accounts of an organization: identities for programs, and their keys
    #[command(subcommand)]
    ServiceAccount(ServiceAccountCmd),
    /// Local users of an organization: people whose account it keeps here, with no identity provider, and who
    /// sign in with a passkey
    #[command(subcommand)]
    User(user::UserCmd),
    /// Groups of an organization's local users: what is given to a group is for everybody in it
    #[command(subcommand)]
    Group(group::GroupCmd),
    /// Nodes
    #[command(subcommand)]
    Node(NodeCmd),
    /// Members of the store (controllers and standby controllers)
    #[command(subcommand)]
    Member(MemberCmd),
    /// Storage pools
    #[command(subcommand)]
    Pool(PoolCmd),
    /// Volume types
    #[command(subcommand)]
    VolumeType(TypeCmd),
    /// Volumes (needs --project)
    #[command(subcommand)]
    Volume(VolumeCmd),
    /// Instances (needs --project)
    #[command(subcommand)]
    Instance(InstanceCmd),
    /// What creates and deletes began in the project, and whether it is over (needs --project)
    #[command(subcommand)]
    Operation(OperationCmd),
    /// Images (the project's, or the platform's with --platform)
    Image(ImageArgs),
    /// Networks (the project's, or host or provider networks with --kind)
    Network(NetworkArgs),
    /// What the platform has for every project: images, volume types, provider networks
    #[command(subcommand)]
    Catalog(CatalogCmd),
    /// Which node or storage pool the instances, volumes and images of every project (or of
    /// --project) are on
    #[command(subcommand)]
    Placement(PlacementCmd),
    /// The cluster level, and the hold that keeps it from rising
    #[command(subcommand)]
    Level(LevelCmd),
    /// Where nodes take their stream of changes: from the leader only, or also from the other
    /// voting controllers
    #[command(subcommand)]
    Streams(StreamsCmd),
    /// The roles a new node receives when it joins (the automatic setup)
    #[command(subcommand)]
    DefaultNodeRoles(DefaultNodeRolesCmd),
    /// The node write budget: how many writes to the cluster's store each node may cause
    #[command(subcommand)]
    NodeWrites(NodeWritesCmd),
    /// Boot attestation: whether nodes must prove what they booted, and the Secure Boot certificates
    /// accepted
    #[command(subcommand)]
    Boot(BootCmd),
    /// The administrator's keys: make one on this machine, list, add, remove or replace the
    /// keys the cluster takes
    #[command(subcommand)]
    AdminKey(AdminKeyCmd),
    /// The cluster's encrypted backup
    #[command(subcommand)]
    Backup(BackupCmd),
    /// The cluster CA certificate
    #[command(subcommand)]
    Ca(CaCmd),
    /// Sign in to an organization in a browser, at its identity provider, or with a passkey (--user,
    /// --super-admin), and keep the session (named by --session, or by the organization)
    Login(LoginArgs),
    /// Who the API takes you for: with a session, the person, their groups and until when
    Whoami {
        /// The organization to ask in (default: the session's)
        #[arg(long, value_parser = common::parse_name)]
        organization: Option<torngat_api::Name>,
    },
    /// Remove a session from this machine (--session, or the one there is). The identity provider
    /// is not told
    Logout,
    /// The version of this client and of the server
    Version,
    /// A raw API call: prints the answer, if it is text (`torngat backup save` saves a backup)
    Api {
        /// GET, HEAD, POST, PATCH, PUT or DELETE (any other is refused, unsent)
        method: String,
        /// Path and query, e.g. /v1/platform/nodes: /v1/platform/... and /v1/orgs/system are asked of
        /// the operators' API (--platform-api), any other of the customers' (--api)
        path: String,
        /// File with the JSON body, or - for standard input
        #[arg(long, value_parser = path_arg())]
        data: Option<PathBuf>,
    },
}

/// Prints the client's version and, if the server answers, the server's.
async fn version(cli: &Cli) {
    use torngat_api::version::{NAME, VERSION, VersionInfo};
    let server = async {
        let c = client(cli)?;
        let body = c.request("GET", "/v1/version", None).await?;
        serde_json::from_slice::<VersionInfo>(&body).map_err(|e| e.to_string())
    }
    .await
    .map_err(|e: String| output::one_line(&e));
    if let Err(e) = &server {
        eprintln!("the server's version is not known: {e}");
    }
    if cli.output == Some(Format::Json) {
        print_json(&json!({
            "client": {"version": VERSION, "name": NAME},
            "server": server.as_ref().ok(),
        }));
        return;
    }
    let mut rows = vec![vec!["client".to_string(), VERSION.into(), NAME.into()]];
    if let Ok(s) = &server {
        rows.push(vec!["server".into(), s.version.clone(), s.name.clone()]);
    }
    print(&output::table(&["", "VERSION", "NAME"], &rows));
}

/// A delete that loses data wants the project typed: that of a volume, of an instance (its boot disk
/// goes with it) and of a project's image (an uploaded one is gone unless the user still has the
/// file). The project of the variable may be another than the one that is meant.
const DELETE_UNTYPED: &str = "the delete of a volume, an instance or a project's image needs \
     --project ORG/PROJECT on the command line (TORNGAT_PROJECT is not enough for it: none of them \
     can be brought back). Nothing was sent";

/// Whose `--org` may be left out while a session is current: they then ask in its organization. None of them
/// deletes, gives or takes away: for that the organization is typed.
const IN_THE_CURRENT: [&[&str]; 13] = [
    &["project", "list"],
    &["folder", "list"],
    &["service-account", "list"],
    &["user", "list"],
    &["group", "list"],
    &["external-org", "list"],
    &["deny-rule", "list"],
    &["custom-constraint", "list"],
    &["custom-constraint", "test"],
    &["tag", "key", "list"],
    &["catalog", "images"],
    &["catalog", "volume-types"],
    &["catalog", "networks"],
];

/// `command`, in which the `--org` of the command at `path` is `organization` where it is not given.
fn with_default(
    command: clap::Command,
    path: &[&str],
    organization: &'static str,
) -> clap::Command {
    let Some((name, rest)) = path.split_first() else {
        return command.mut_args(|arg| match arg.get_id() == "org" {
            true => arg.required(false).default_value(organization),
            false => arg,
        });
    };
    command.mut_subcommands(|sub| match sub.get_name() == *name {
        true => with_default(sub, rest, organization),
        false => sub,
    })
}

/// [`parse_with`] the organization of the `current` session in place of an `--org` that is not given, if the
/// command acts with that session.
fn parse_args(
    args: &[std::ffi::OsString],
    current: Option<Result<session::Current, String>>,
) -> Result<Cli, clap::Error> {
    let organization = current.as_ref().and_then(|c| c.as_ref().ok());
    let organization = organization.map(|c| c.organization.clone());
    let mut cli = parse_with(args, organization.as_ref())?;
    cli.current = current;
    if organization.is_some() && cli.acts_with().is_none() {
        // For who acts otherwise the organization is needed as always.
        let current = cli.current.take();
        cli = parse_with(args, None)?;
        cli.current = current;
    }
    Ok(cli)
}

/// `args` as a command, and how some of its options were given. A delete that loses data
/// ([`DELETE_UNTYPED`]) whose project was not typed is refused here, before anything else is done. A
/// platform image (`--platform`) is in no project.
fn parse_with(
    args: &[std::ffi::OsString],
    organization: Option<&torngat_api::Name>,
) -> Result<Cli, clap::Error> {
    let mut command = Cli::command();
    if let Some(organization) = organization {
        // For the parser it lasts as long as the program.
        let organization = organization.to_string().leak();
        for path in IN_THE_CURRENT {
            command = with_default(command, path, organization);
        }
    }
    let matches = command.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches);
    let mut cli = cli.map_err(|e| e.format(&mut command))?;
    let option = |id| matches.value_source(id) == Some(ValueSource::CommandLine);
    (cli.key_option, cli.session_option) = (option("key_file"), option("session"));
    cli.project_typed = option("project");
    cli.api_given = matches.value_source("api") != Some(ValueSource::DefaultValue);
    let needs_typed = matches!(
        cli.command,
        Command::Volume(VolumeCmd::Delete(_))
            | Command::Instance(InstanceCmd::Delete(_))
            | Command::Image(ImageArgs {
                platform: false,
                cmd: ImageCmd::Delete(_),
            })
    );
    if needs_typed && !cli.project_typed {
        let kind = clap::error::ErrorKind::MissingRequiredArgument;
        return Err(command.error(kind, DELETE_UNTYPED));
    }
    Ok(cli)
}

/// The API's client: with the session chosen, else with the key file. With an administrator's key of the
/// default place the customers' API is asked with the one session there is.
fn client(cli: &Cli) -> Result<Client, String> {
    let with_key = || Client::new(cli.apis(), &key_file(cli)?, &ca_file(cli));
    match session::chosen(cli)? {
        Chosen::Session(session) => with_session(cli)(*session),
        Chosen::Current(session, organization) => {
            let (from, with) = (session.again(), with_session(cli));
            let find = move |to: &torngat_api::Name| with(from.linked(to)?);
            Ok(with_session(cli)(*session)?.or_linked(organization, find))
        }
        Chosen::KeyFile => with_key(),
        Chosen::AdministratorKey => {
            let with_session = with_session(cli);
            let find = move || with_session(session::the_only()?);
            Ok(with_key()?.or_session(find))
        }
    }
}

/// What makes the client of a session, with what `cli` gives.
fn with_session(cli: &Cli) -> impl Fn(Place) -> Result<Client, String> + Send + Sync + use<> {
    let given = cli.api_given.then(|| cli.api.clone());
    let platform_api = cli.platform_api.clone();
    let ca_file = cli.ca_file.is_some().then(|| ca_file(cli));
    move |session| {
        let (apis, ca, key) = session.api()?;
        session.say_if_super_admin()?;
        let ca = ca_file.as_ref().map_or(Ok(ca), ClusterCa::read)?;
        let apis = given.as_ref().unwrap_or(&apis);
        Client::signed_in((apis, &platform_api), session, key, ca)
    }
}

/// Runs the command: its exit status, or why it failed (exit status 1).
async fn run(cli: &Cli, body: Option<zeroize::Zeroizing<Vec<u8>>>) -> Result<ExitCode, String> {
    match &cli.command {
        Command::Operation(cmd) => operation::run(&client(cli)?, cli, cmd).await,
        Command::Volume(VolumeCmd::Delete(a)) => {
            compute::delete(&client(cli)?, cli, (&VOLUME, "volume"), a).await
        }
        Command::Instance(InstanceCmd::Delete(a)) => {
            compute::delete(&client(cli)?, cli, (&INSTANCE, "instance"), a).await
        }
        Command::Instance(InstanceCmd::Start(a)) => {
            compute::power(&client(cli)?, cli, "start", a).await
        }
        Command::Instance(InstanceCmd::Stop(a)) => {
            compute::power(&client(cli)?, cli, "stop", a).await
        }
        Command::Instance(InstanceCmd::Create(a)) => {
            let c = client(cli)?;
            let mut keys = Vec::new();
            for f in &a.ssh_key_files {
                let text = std::fs::read_to_string(f)
                    .map_err(|e| format!("cannot read the file given to --ssh-key-file: {e}"))?;
                keys.extend(parse_ssh_keys(&text));
            }
            let instance = (&a.name, instance_body(a, keys)?);
            compute::create(&c, cli, &INSTANCE, instance, &a.wait).await
        }
        Command::Image(ImageArgs { platform, cmd }) => {
            let c = client(cli)?;
            let kind = if *platform { &PLATFORM_IMAGE } else { &IMAGE };
            match cmd {
                ImageCmd::Read(cmd) => read(&c, kind, cli, cmd).await.map(|()| ExitCode::SUCCESS),
                ImageCmd::Delete(a) => compute::delete(&c, cli, (kind, "image"), a).await,
                ImageCmd::Upload(a) => upload::run(&c, cli, kind, a).await,
                ImageCmd::Import(a) => {
                    let image = (&a.name, image_body(a)?);
                    compute::create(&c, cli, kind, image, &a.wait).await
                }
            }
        }
        _ => run_plain(cli, body).await.map(|()| ExitCode::SUCCESS),
    }
}

/// [`run`] of a command that has no exit status of its own.
async fn run_plain(cli: &Cli, body: Option<zeroize::Zeroizing<Vec<u8>>>) -> Result<(), String> {
    match &cli.command {
        // Works without a key or a reachable server: the client's version is always known.
        Command::Version => {
            version(cli).await;
            return Ok(());
        }
        Command::AdminKey(AdminKeyCmd::New { label }) => return new_admin_key(cli, label),
        Command::AdminKey(AdminKeyCmd::Fingerprint) => {
            println!("{}", http::KeyFile::read(&key_file(cli)?)?.fingerprint()?);
            return Ok(());
        }
        Command::AdminKey(AdminKeyCmd::Replace { new_key_file, name }) => {
            let new_key_file = FileArg::given(new_key_file.clone(), "--new-key-file");
            return replace_admin_key(cli, &new_key_file, name).await;
        }
        Command::Ca(CaCmd::Download {
            ca_fingerprint,
            out,
            force,
        }) => {
            let out = match out {
                Some(p) => FileArg::given(p.clone(), "--out"),
                None => FileArg::default(config_file("ca.pem")?),
            };
            return trust(cli.apis(), ca_fingerprint, &out, *force).await;
        }
        Command::Login(a) => return login::login(cli, a).await,
        Command::Logout => return session::logout(cli).await,
        Command::Org(OrgCmd::Switch(a)) => return session::switch(cli, a).await,
        _ => {}
    }
    let client = client(cli)?;
    let c = &client;
    match &cli.command {
        Command::Org(cmd) => tenancy::org(c, cli, cmd).await,
        Command::Folder(cmd) => tenancy::folder(c, cli, cmd).await,
        Command::Project(cmd) => tenancy::project(c, cli, cmd).await,
        Command::Suspension(cmd) => suspension::suspension(c, cli, cmd).await,
        Command::Support(cmd) => support::run(c, cli, cmd).await,
        Command::Quota(cmd) => quota::quota(c, cli, cmd).await,
        Command::Provider(cmd) => provider::run(c, cli, cmd).await,
        Command::Access(cmd) => access::access(c, cli, cmd).await,
        Command::DenyRule(cmd) => deny_rule::run(c, cli, cmd).await,
        Command::ExternalOrg(cmd) => external::run(c, cli, cmd).await,
        Command::CustomConstraint(cmd) => custom_constraint::run(c, cli, cmd).await,
        Command::Role(cmd) => access::role(c, cli, cmd).await,
        Command::Tag(cmd) => tag::run(c, cli, cmd).await,
        Command::ServiceAccount(cmd) => service_account::run(c, cli, cmd).await,
        Command::User(cmd) => user::run(c, cli, cmd).await,
        Command::Group(cmd) => group::run(c, cli, cmd).await,
        Command::Node(NodeCmd::Crud(k)) => crud(c, &NODE, cli, k).await,
        Command::Member(MemberCmd::List { removed: true }) => {
            show_removals(c, cli, None, true, |r| {
                r.pointer("/member").is_some_and(Value::is_u64)
            })
            .await
        }
        Command::Node(NodeCmd::Removals { node, ended }) => {
            show_removals(c, cli, node.as_ref(), *ended, |_| true).await
        }
        Command::Member(MemberCmd::Remove {
            node,
            confirm,
            drop_report_time,
        }) => end_waits(c, cli, node, None, (confirm.as_ref(), *drop_report_time)).await,
        Command::Node(NodeCmd::ForceRemove {
            node,
            role,
            confirm,
            drop_report_time,
            wait,
        }) => match (*role == torngat_api::node::Role::Compute, wait) {
            (true, _) if *drop_report_time => Err("--drop-report-time is for a member role: the \
                 removal of compute does not wait for a membership report"
                .into()),
            (true, _) => force_compute(c, cli, node, confirm.as_ref(), *wait).await,
            (false, Some(_)) => {
                Err("--wait is for compute: the removal of a member role is forced at once".into())
            }
            (false, None) => {
                let asked = (confirm.as_ref(), *drop_report_time);
                end_waits(c, cli, node, Some(*role), asked).await
            }
        },
        Command::Node(NodeCmd::CancelForceRemoveRole { node }) => {
            cancel_force_remove(c, cli, node).await
        }
        Command::Member(MemberCmd::List { removed: false }) => {
            let v = parse(&c.request("GET", "/v1/platform/members", None).await?)?;
            if cli.output == Some(Format::Json) {
                print_json(&v);
                return Ok(());
            }
            let items = v["members"].as_array().cloned().unwrap_or_default();
            print(&output::render(&output::MEMBERS, &items));
            for note in output::member_notes(&v, time::OffsetDateTime::now_utc()) {
                eprintln!("{note}");
            }
            Ok(())
        }
        Command::Member(MemberCmd::Renew { node }) => {
            let path = format!("/v1/platform/members/{node}:renew");
            let body = c.request("POST", &path, None).await?;
            if cli.output == Some(Format::Json) {
                answer(&body);
            } else {
                print(&format!(
                    "node {node}: its membership is ending; the controller makes it a new member, \
                     and the node takes a fresh copy of the store by itself (`torngat member \
                     list` shows it)\n"
                ));
            }
            Ok(())
        }
        Command::Node(NodeCmd::RenewalToken {
            name,
            out,
            ttl_seconds,
        }) => renewal_token(c, name, out, *ttl_seconds).await,
        Command::Node(NodeCmd::SetRoles {
            name,
            roles,
            peer_address,
        }) => {
            let path = NODE.item_path(None, name)?;
            let roles: std::collections::BTreeSet<_> = roles.0.iter().collect();
            let mut spec = json!({ "roles": roles });
            if let Some(a) = peer_address {
                spec["peer_address"] = json!(a);
            }
            let out = patch_spec(c, &path, spec).await?;
            if peer_address.is_none()
                && let Some(note) = member_address_note(&out)
            {
                eprintln!("{note}");
            }
            for note in removal_notes(&out) {
                eprintln!("{note}");
            }
            role_notes(&out);
            Ok(())
        }
        Command::Node(NodeCmd::Register {
            name,
            roles,
            labels,
        }) => {
            let roles: std::collections::BTreeSet<_> = roles.0.iter().collect();
            let body = json!({"roles": roles, "labels": label_map(labels)?});
            create(c, &NODE_REGISTRATION, cli, name, body).await
        }
        Command::Node(NodeCmd::Registrations) => {
            read(c, &NODE_REGISTRATION, cli, &Read::List).await
        }
        Command::Node(NodeCmd::Unregister { name }) => {
            let path = NODE_REGISTRATION.item_path(None, name)?;
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
        Command::Node(NodeCmd::SetLabels { name, labels }) => {
            let labels = labels_arg(labels)?;
            let path = NODE.item_path(None, name)?;
            patch_read(c, &path, |node| relabelled(node, &labels))
                .await
                .map(drop)
        }
        Command::Node(NodeCmd::SetHostVersion { name, version }) => {
            let path = NODE.item_path(None, name)?;
            // An empty argument is not the request to clear it, which the API takes from an empty
            // string too.
            if version.is_empty() {
                return Err("the version is empty: give a release version, or `none`".into());
            }
            let version = (version != "none").then_some(version);
            let change = json!({"spec": {"host_version": version}});
            patch_read(c, &path, |_| change.clone()).await.map(drop)
        }
        Command::Node(NodeCmd::Ineligible { name, role }) => {
            let path = NODE.item_path(None, name)?;
            role_notes(&patch_read(c, &path, |_| placement_change(*role, false)).await?);
            Ok(())
        }
        Command::Node(NodeCmd::Eligible { name, role }) => {
            let path = NODE.item_path(None, name)?;
            role_notes(&patch_read(c, &path, |_| placement_change(*role, true)).await?);
            Ok(())
        }
        Command::Level(cmd) => level(c, cmd).await,
        Command::Streams(cmd) => streams(c, cmd).await,
        Command::DefaultNodeRoles(cmd) => default_node_roles(c, cmd).await,
        Command::NodeWrites(cmd) => node_writes(c, cmd).await,
        Command::Boot(BootCmd::Show) => {
            print_boot(&parse(&c.request("GET", BOOT_SETTING, None).await?)?);
            Ok(())
        }
        Command::Boot(BootCmd::SetRequired { required }) => {
            change_boot(c, |setting| {
                setting["required"] = json!(required);
                Ok(())
            })
            .await
        }
        Command::Boot(BootCmd::AddSigner(a)) => {
            change_signer(c, a.list, cert_sha256(&a.cert)?, true).await
        }
        Command::Boot(BootCmd::RemoveSigner(a)) => {
            change_signer(c, a.list, signer_sha256(a)?, false).await
        }
        Command::Pool(PoolCmd::Crud(k)) => crud(c, &POOL, cli, k).await,
        Command::Pool(PoolCmd::Create {
            name,
            node,
            driver,
            source,
        }) => create(c, &POOL, cli, name, pool_body(node, *driver, source)).await,
        Command::VolumeType(TypeCmd::Crud(k)) => crud(c, &VOLUME_TYPE, cli, k).await,
        Command::VolumeType(TypeCmd::Create {
            name,
            pools,
            description,
        }) => {
            let body = type_body(pools, description.as_deref());
            create(c, &VOLUME_TYPE, cli, name, body).await
        }
        Command::Volume(VolumeCmd::Read(k)) => read(c, &VOLUME, cli, k).await,
        Command::Volume(VolumeCmd::Create {
            name,
            volume_type,
            size_gib,
        }) => create(c, &VOLUME, cli, name, volume_body(volume_type, *size_gib)).await,
        Command::Volume(VolumeCmd::Resize { name, size_gib }) => {
            let path = VOLUME.item_path(cli.project()?, name)?;
            patch_spec(c, &path, json!({"size_gib": size_gib}))
                .await
                .map(drop)
        }
        Command::Instance(InstanceCmd::Read(k)) => read(c, &INSTANCE, cli, k).await,
        Command::Instance(InstanceCmd::Console { name, bytes }) => {
            let mut path = format!(
                "{}/consoleOutput",
                INSTANCE.item_path(cli.project()?, name)?
            );
            if let Some(b) = bytes {
                let _ = write!(path, "?bytes={b}");
            }
            print(&output::sanitize(&c.request("GET", &path, None).await?));
            Ok(())
        }
        Command::Network(NetworkArgs { kind, cmd }) => {
            let k = match kind {
                NetKind::Host => &HOST_NETWORK,
                NetKind::Provider => &PROVIDER_NETWORK,
                NetKind::Project => &NETWORK,
            };
            match cmd {
                NetworkCmd::Crud(op) => crud(c, k, cli, op).await,
                NetworkCmd::Create(a) => create(c, k, cli, &a.name, a.body(*kind)?).await,
            }
        }
        Command::Catalog(cmd) => catalog::catalog(c, cli, cmd).await,
        Command::Placement(cmd) => placement::placement(c, cli, cmd).await,
        Command::AdminKey(AdminKeyCmd::List) => {
            let keys = admin_keys(c).await?;
            if cli.output == Some(Format::Json) {
                print_json(&json!(AdminKeyList { keys }));
            } else {
                let rows = admin_keys_rows(&keys);
                print(&output::table(&["NAME", "FINGERPRINT"], &rows));
            }
            Ok(())
        }
        Command::AdminKey(AdminKeyCmd::Add { name, fingerprint }) => {
            let fingerprint = torngat_pki::admin::AdminFingerprint::parse(fingerprint)?;
            let body = AdminKeyEntry {
                name: name.clone(),
                fingerprint: fingerprint.to_string(),
            };
            let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
            answer(&c.request("POST", ADMIN_KEYS, Some(body)).await?);
            Ok(())
        }
        Command::AdminKey(AdminKeyCmd::Remove { name, fingerprint }) => {
            let path = match fingerprint {
                Some(f) => remove_key_path(
                    name.as_str(),
                    &torngat_pki::admin::AdminFingerprint::parse(f)?.to_string(),
                ),
                None => format!("{ADMIN_KEYS}/{name}"),
            };
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
        Command::Backup(BackupCmd::Save { file }) => backup::save(c, file).await,
        Command::Whoami { organization } => session::whoami(c, organization.as_ref()).await,
        Command::Version
        | Command::Operation(_)
        | Command::Image(_)
        | Command::Volume(VolumeCmd::Delete(_))
        | Command::Instance(
            InstanceCmd::Delete(_)
            | InstanceCmd::Create(_)
            | InstanceCmd::Start(_)
            | InstanceCmd::Stop(_),
        )
        | Command::Login(_)
        | Command::Logout
        | Command::Ca(CaCmd::Download { .. })
        | Command::AdminKey(
            AdminKeyCmd::New { .. } | AdminKeyCmd::Fingerprint | AdminKeyCmd::Replace { .. },
        ) => Ok(()),
        Command::Api { method, path, .. } => {
            if !path.starts_with('/') {
                return Err("the path must start with /".into());
            }
            let body = body.map(|mut b| std::mem::take(&mut *b));
            let answer = c.fetch(method, path, body, http::TIMEOUT).await?;
            // Made safe for a terminal, anything but text would be damaged without a word.
            if !answer.is_empty() && !output::is_text_type(answer.header(CONTENT_TYPE)) {
                return Err(output::NOT_TEXT.into());
            }
            let out = answer.bytes().await?;
            if !output::is_text(&out) {
                return Err(output::NOT_TEXT.into());
            }
            // JSON stays JSON (hidden characters escaped); anything else is shown safely.
            match serde_json::from_slice::<Value>(&out) {
                Ok(v) => print_json(&v),
                Err(_) => {
                    print(&output::sanitize(&out));
                    if !out.ends_with(b"\n") && !out.is_empty() {
                        print("\n");
                    }
                }
            }
            Ok(())
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let all: Vec<_> = std::env::args_os().collect();
    if armoured(all.get(1..).unwrap_or_default(), |v| std::env::var_os(v)) {
        eprintln!("error: {ARMOUR_REFUSED}");
        return ExitCode::from(2);
    }
    let cli = parse_args(&all, session::current()).unwrap_or_else(|e| without_input(e).exit());
    // `torngat api`'s body is read first: one that holds a private key is refused before
    // anything else, as a usage error.
    let data = match &cli.command {
        Command::Api { data, .. } => data.as_deref(),
        _ => None,
    };
    let result = match api_body(data) {
        Ok(Some(b)) if holds_private_key(&b) => {
            eprintln!("error: {PRIVATE_KEY_REFUSED}");
            return ExitCode::from(2);
        }
        Ok(body) => run(&cli, body).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(status) => status,
        Err(e) => {
            // Error text may echo what a tenant wrote.
            eprintln!("error: {}", output::one_line(&e));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use torngat_api::Name;

    pub(super) fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    pub(super) fn parsed(argv: &[&str]) -> Command {
        let mut v = vec!["torngat"];
        v.extend_from_slice(argv);
        Cli::try_parse_from(v).unwrap().command
    }

    /// The command line of the page on service accounts says where the API is: with a key file nothing
    /// else does, and the default is this machine.
    #[test]
    fn the_page_s_program_goes_to_the_customers_api() {
        let page = include_str!("../../../docs/user/service-accounts.md");
        let (_, used) = page.split_once("\n## Use it\n").unwrap();
        let line = used.lines().find(|l| l.starts_with("torngat ")).unwrap();
        let cli = Cli::try_parse_from(line.split(' ')).unwrap();
        assert!(!cli.api.is_empty());
        for api in &cli.api {
            assert!(api.starts_with("https://192.0.2.") && api.ends_with(":8443"));
        }
        assert!(cli.ca_file.is_some() && cli.key_file.is_some());
        assert!(matches!(cli.command, Command::Whoami { organization } if organization.is_some()));
    }

    /// No old name is left in what `torngat` says of itself: its commands, options, value names and help.
    /// The rest of what users read is scanned in `torngat-apiserver`'s `names` test.
    #[test]
    fn help_has_no_old_name() {
        const REFUSED: &[&str] = &[
            "emergency",
            "visit",
            "freez",
            "froz",
            "thaw",
            "lifted",
            "suspension lift",
            "outside organization",
            "torngat outside",
            "account outside",
            "newreference",
            "new-reference",
            "reference_time",
            "--reference",
            "member forget",
            "withdraw",
            "force-withdraw",
            "custom limit",
            "custom-limit",
            "lets_in",
            "lets_out",
            "lets-",
            "boot proof",
            "boot-proof",
            "torngat trust",
            "new-nodes",
        ];
        fn said(command: &clap::Command, path: String, out: &mut Vec<(String, String)>) {
            let mut text = vec![path.clone()];
            text.extend(command.get_all_aliases().map(str::to_owned));
            let about = [command.get_about(), command.get_long_about()];
            text.extend(about.into_iter().flatten().map(ToString::to_string));
            for arg in command.get_arguments() {
                text.extend(arg.get_long().map(|l| format!("--{l}")));
                let names = arg.get_value_names().unwrap_or_default();
                text.extend(names.iter().map(ToString::to_string));
                let help = [arg.get_help(), arg.get_long_help()];
                text.extend(help.into_iter().flatten().map(ToString::to_string));
            }
            for sub in command.get_subcommands() {
                said(sub, format!("{path} {}", sub.get_name()), out);
            }
            out.push((path, text.join("\n").to_lowercase()));
        }
        let mut commands = Vec::new();
        said(&Cli::command(), "torngat".to_owned(), &mut commands);
        assert!(commands.len() > 100, "{}", commands.len());
        let mut found = Vec::new();
        for (path, mut text) in commands {
            // The ordinary word.
            text = text.replace("emergency stop", "");
            // A request for access or for support says which of the caller's own it is for.
            if path.contains("request") || path.starts_with("torngat support") {
                text = text.replace("--reference", "");
            }
            let old = REFUSED.iter().filter(|old| text.contains(*old));
            found.extend(old.map(|old| format!("{path}: {old}")));
        }
        assert!(found.is_empty(), "{found:#?}");
    }

    /// The organization of the current session is the default of every `--org` that is needed otherwise, and of
    /// none of a command that deletes, gives or takes away. Positional ones stay needed.
    #[test]
    fn the_current_organization_is_the_default_of_lists_alone() {
        type Found = Vec<(Vec<String>, bool)>;
        fn orgs(command: &clap::Command, path: &[String], out: &mut Found) {
            let org = command
                .get_arguments()
                .find(|a| a.get_long() == Some("org"));
            if let Some(org) = org {
                // By its text: the scan of `torngat-pki` takes clap's own name for this for one of TLS.
                let has_default = !format!("{org:?}").contains("default_vals: []");
                assert!(!(has_default && org.is_required_set()), "{path:?}");
                if has_default || org.is_required_set() {
                    out.push((path.to_vec(), has_default));
                }
            }
            for sub in command.get_subcommands() {
                orgs(sub, &[path, &[sub.get_name().to_owned()]].concat(), out);
            }
        }
        let (mut before, mut after) = (Found::new(), Found::new());
        orgs(&Cli::command(), &[], &mut before);
        let command = IN_THE_CURRENT
            .into_iter()
            .fold(Cli::command(), |c, path| with_default(c, path, "acme"));
        orgs(&command, &[], &mut after);
        assert_eq!(before.len(), IN_THE_CURRENT.len());
        for ((path, had), (same, has)) in before.iter().zip(&after) {
            assert_eq!((path, *had, *has), (same, false, true));
            let last = path.last().unwrap().as_str();
            assert!(
                ["list", "test"].contains(&last) || path[0] == "catalog",
                "{path:?}"
            );
        }
    }

    /// The first word of a command line of `torngat` that names no command or option of it.
    fn unknown_word<'a>(torngat: &clap::Command, line: &'a str) -> Option<&'a str> {
        let mut at = torngat;
        // What a shell puts in is not read.
        let line = line.split_once("$(").map_or(line, |(before, _)| before);
        let mut words = line.split_whitespace().skip(1);
        while let Some(word) = words.next() {
            if word.starts_with(['#', '|', '>', '&', ';']) {
                break;
            }
            let word = word.trim_matches(['[', ']', '(', ')', ',']);
            if let Some(option) = word.strip_prefix('-') {
                let name = option.trim_start_matches('-').split(['=', '|']).next()?;
                let arg = at.get_arguments().find(|a| {
                    a.get_long() == Some(name)
                        || a.get_all_aliases().is_some_and(|all| all.contains(&name))
                        || a.get_short().is_some_and(|c| name == c.to_string())
                });
                match arg {
                    Some(arg) if arg.get_action().takes_values() && !option.contains('=') => {
                        words.next();
                    }
                    Some(_) => {}
                    None => return Some(word),
                }
            } else if at.has_subcommands() {
                let mut named = word.split('|').map(|w| at.find_subcommand(w));
                match named.next().flatten() {
                    Some(sub) if named.all(|s| s.is_some()) => at = sub,
                    // A placeholder or an ellipsis, not a word of a command.
                    _ if !word.starts_with(|c: char| c.is_ascii_lowercase()) => break,
                    _ => return Some(word),
                }
            }
        }
        None
    }

    fn markdown(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                markdown(&path, found);
            } else if path.extension().is_some_and(|e| e == "md") {
                found.push(path);
            }
        }
    }

    /// Every `torngat` command that a guide or a README shows, in a block or in a line of text, names
    /// commands and options that there are. The map of old names to new ones is not read.
    #[test]
    fn the_guides_commands_are_commands() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files: Vec<_> = [
            "README.md",
            "web/README.md",
            "image/README.md",
            "docs/README.md",
        ]
        .map(|f| root.join(f))
        .into();
        markdown(&root.join("docs/user"), &mut files);
        markdown(&root.join("docs/admin"), &mut files);
        let mut torngat = Cli::command();
        torngat.build();
        let (mut read, mut wrong) = (0, Vec::new());
        for file in files {
            let page = std::fs::read_to_string(&file).unwrap();
            let (mut lines, mut text) = (Vec::new(), String::new());
            let (mut block, mut map) = (false, false);
            for line in page.lines() {
                if line.starts_with("## ") && !block {
                    map = line == "## Names changed to standard terms (breaking)";
                }
                if map {
                    continue;
                }
                if line.trim_start().starts_with("```") {
                    block = !block;
                } else if block {
                    let at = line.find("torngat ");
                    let at = at.filter(|i| *i == 0 || line[..*i].ends_with([' ', '(']));
                    lines.extend(at.map(|i| line[i..].to_owned()));
                } else {
                    text.push_str(line);
                    text.push(' ');
                }
            }
            let spans = text.split('`').skip(1).step_by(2);
            lines.extend(
                spans
                    .filter(|s| s.starts_with("torngat "))
                    .map(str::to_owned),
            );
            for line in lines {
                // The change notes name it as a command that is gone.
                if line == "torngat org recover" {
                    continue;
                }
                read += 1;
                if let Some(word) = unknown_word(&torngat, &line) {
                    wrong.push(format!("{}: `{word}` in {line}", file.display()));
                }
            }
        }
        assert!(read > 300, "{read}");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn version_command() {
        assert!(matches!(parsed(&["version"]), Command::Version));
        let e = Cli::try_parse_from(["torngat", "--version"]).unwrap_err();
        assert_eq!(
            e.to_string().trim(),
            format!("torngat {}", torngat_api::version::LONG)
        );
    }
}
