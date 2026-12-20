//! `torngat`: a command-line client for the Torngat API.

mod http;
mod output;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use std::fmt::Write as _;

use std::net::Ipv4Addr;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::admin::{AdminKeyEntry, AdminKeyList};
use torngat_api::compute::{BootDisk, DiskRef, ImageRef, InstanceSpec, PowerState};
use torngat_api::image::{Checksum, ImageSource, ImageSpec};
use torngat_api::network::{
    Cidr, HostNetworkSpec, IpPool, NetworkSpec, PoolScope, ProviderNetworkSpec, TrafficRole,
};
use torngat_api::{Name, NameError};

use http::{ApiError, Client};
use output::{Columns, FileArg};

/// Tries of a read-modify-write: the first, and retries after `409`.
const RMW_TRIES: u32 = 4;
const PAGE_SIZE: u32 = 100;

#[derive(Parser)]
#[command(
    name = "torngat",
    version = torngat_api::version::LONG,
    about = "Command-line client for the Torngat API"
)]
struct Cli {
    /// API address: https://HOST:PORT. Several, comma-separated or the option given again: the
    /// API of each controller, tried in order while nothing was done at one: it cannot be reached,
    /// or answers 503 with Retry-After (no leader now), 429 (this address held back or too busy)
    /// or 503 to a read (a controller that does not lead sends the request to the one that
    /// leads). A 503 to a change, or a change not answered, is the answer: it may have been made.
    /// The default is the controller's loopback listener, on the controller itself (on a
    /// controller that does not lead, the client follows it to the leader's port 8443).
    #[arg(
        long,
        global = true,
        env = "TORNGAT_API",
        value_delimiter = ',',
        default_value = "https://127.0.0.1:8080"
    )]
    api: Vec<String>,
    /// The cluster CA certificate (PEM, that one alone) that the API is verified against, as
    /// api.torngat whatever its address. Default: ~/.config/torngat/ca.pem if it exists (`torngat
    /// trust` writes it), else the node's own copy, /var/lib/torngat/identity/ca.pem
    #[arg(long, global = true, env = "TORNGAT_CA_FILE", value_parser = path_arg())]
    ca_file: Option<PathBuf>,
    /// The administrator's key file (certificate and private key, PEM), made with `torngat
    /// admin-key new`: the client proves this key to the API. Default:
    /// ~/.config/torngat/admin.pem
    #[arg(long, global = true, env = "TORNGAT_KEY_FILE", value_parser = path_arg())]
    key_file: Option<PathBuf>,
    /// Project for volumes, instances, images and networks of a project, as ORG/PROJECT.
    #[arg(long, global = true, env = "TORNGAT_PROJECT")]
    project: Option<String>,
    /// Output format (default: a table for lists, JSON for get).
    #[arg(short, long, global = true, value_enum)]
    output: Option<Format>,
    #[command(subcommand)]
    command: Command,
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
enum Command {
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
    /// Images (the project's, or the platform's with --platform)
    Image(ImageArgs),
    /// Networks (the project's, or host or provider networks with --kind)
    Network(NetworkArgs),
    /// The cluster level, and the hold that keeps it from rising
    #[command(subcommand)]
    Level(LevelCmd),
    /// Where nodes take their stream of changes: from the leader only, or also from the other
    /// voting controllers
    #[command(subcommand)]
    Streams(StreamsCmd),
    /// The roles a new node receives when it joins (the automatic setup)
    #[command(subcommand)]
    NewNodes(NewNodesCmd),
    /// The node write budget: how many writes to the cluster's store each node may cause
    #[command(subcommand)]
    NodeWrites(NodeWritesCmd),
    /// Boot proof: whether nodes must prove what they booted, and the Secure Boot certificates
    /// accepted
    #[command(subcommand)]
    Boot(BootCmd),
    /// The administrator's keys: make one on this machine, list, add, remove or replace the
    /// keys the cluster takes
    #[command(subcommand)]
    AdminKey(AdminKeyCmd),
    /// Fetch the cluster CA certificate from the API at --api (the first address that presents
    /// it) and keep it (in ~/.config/torngat/ca.pem, or --out) only if its fingerprint is the one
    /// given: the `CA:` line that `torngatd init` printed. Nothing else from that connection is
    /// used
    Trust {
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
    /// The version of this client and of the server
    Version,
    /// A raw API call: prints the answer
    Api {
        /// GET, HEAD, POST, PATCH, PUT or DELETE (any other is refused, unsent)
        method: String,
        /// Path and query, e.g. /v1/platform/nodes
        path: String,
        /// File with the JSON body, or - for standard input
        #[arg(long, value_parser = path_arg())]
        data: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum AdminKeyCmd {
    /// Make a new administrator key (ECDSA P-256) and a self-signed certificate for it on this
    /// machine, in a new file only you can read (--key-file, default ~/.config/torngat/admin.pem),
    /// and print its fingerprint, for `torngatd init --admin-key` or `torngat admin-key add`.
    /// Nothing is sent anywhere
    New {
        /// A label written in the certificate, for you (at most 64 characters). The certificate is
        /// presented to the API in every connection
        #[arg(long, default_value = "torngat administrator", value_parser = label_arg)]
        label: String,
    },
    /// Print the fingerprint of the key in --key-file
    Fingerprint,
    /// List the keys the cluster takes as the administrator's
    List,
    /// Add a key the cluster takes as the administrator's (at most 4)
    Add {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// `torngatk1-sha256:<64 hex>`, as `torngat admin-key new` printed it
        #[arg(allow_hyphen_values = true)]
        fingerprint: String,
    },
    /// Remove a key: refused for the last one and for the key of --key-file (remove it with
    /// another key)
    Remove {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Remove it only if it is this key (`torngatk1-sha256:<64 hex>`): another key put under
        /// that name meanwhile stays
        #[arg(long, allow_hyphen_values = true)]
        fingerprint: Option<String>,
    },
    /// Replace the key of --key-file by the key of --new-key-file: adds the new key, makes one
    /// call with it, then removes the old one. Stops before the removal if the call fails. Run it
    /// again after a cut: it goes on from what the cluster holds
    Replace {
        /// The new key's file (`torngat admin-key new --key-file <file>`)
        #[arg(long, value_parser = path_arg())]
        new_key_file: PathBuf,
        /// The new key's name in the cluster
        #[arg(long, value_parser = parse_name)]
        name: Name,
    },
}

#[derive(Subcommand, Debug)]
enum LevelCmd {
    /// Show the level (the release every member of the store runs) and whether it is held
    Show,
    /// Keep the level from rising, for example to be able to go back to the previous release
    Hold,
    /// Let the level rise again, once every member runs a higher release
    Unhold,
}

#[derive(Subcommand, Debug)]
enum StreamsCmd {
    /// Show where nodes take their stream of changes
    Show,
    /// Nodes take their stream from the leader only (the default)
    Leader,
    /// Nodes may take their stream from any voting controller, chosen from their name
    Voters,
}

#[derive(Subcommand, Debug)]
enum NewNodesCmd {
    /// Show the roles a new node receives when it joins
    Show,
    /// Replace the roles a new node receives when it joins: comma-separated among `compute`,
    /// `storage` and `gateway`, or `none`. Only nodes that join afterwards get them; a node
    /// already listed keeps its roles
    SetRoles {
        /// Comma-separated role names, or `none`
        #[arg(value_parser = parse_roles)]
        roles: Roles,
    },
}

#[derive(Subcommand, Debug)]
enum NodeWritesCmd {
    /// Show the node write budget: writes a second, burst and mode
    Show,
    /// Change the node write budget: only what is given is stored, the rest is kept as it was
    /// (stored, or the default). Refused if someone else changed it meanwhile: run it again
    Set(NodeWritesSet),
}

#[derive(Args, Debug)]
#[group(required = true, multiple = true)]
struct NodeWritesSet {
    /// Writes a second each node may cause once its burst is spent: 1 to 50
    #[arg(long)]
    writes_per_second: Option<u32>,
    /// Writes each node may cause at once: 50 to 5000
    #[arg(long)]
    burst: Option<u32>,
    /// `count`: a node over its budget is served and counted; `enforce`: it is refused and told
    /// when to come back
    #[arg(long, value_parser = ["count", "enforce"])]
    mode: Option<String>,
    /// Writes a second back to the release's default
    #[arg(long, conflicts_with = "writes_per_second")]
    default_writes_per_second: bool,
    /// The burst back to the release's default
    #[arg(long, conflicts_with = "burst")]
    default_burst: bool,
    /// The mode back to the release's default
    #[arg(long, conflicts_with = "mode")]
    default_mode: bool,
}

#[derive(Subcommand, Debug)]
enum MemberCmd {
    /// List the members of the store with their health, as the leader sees it: place in Raft,
    /// entries behind the leader, time since they last answered
    List {
        /// List instead the memberships whose removal ended (done by the node's report, forced or
        /// forgotten), with what the machine of a forced or forgotten one may still hold until it
        /// reports that membership cleared
        #[arg(long)]
        removed: bool,
    },
    /// Give a standby controller a fresh copy of the store: its membership ends and it becomes a
    /// member again under a new number; the node wipes its copy and takes a new one by itself
    Renew {
        #[arg(value_parser = parse_name)]
        node: Name,
    },
    /// Stop waiting for a node whose controller or standby-controller role was taken away and
    /// that never reported that membership cleared (it is gone, or cannot clear it). Nothing is
    /// erased on the node: it may still hold a copy of the store and its member keys, and a
    /// former controller the cluster CA's key and the platform key (not revoked); run `torngatd
    /// member reset` there, or wipe it. Shows what may remain and asks you to type the node's name
    Forget {
        #[arg(value_parser = parse_name)]
        node: Name,
        /// Confirm without a terminal: the node's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
        /// Clear the node's stored report time first, once the controllers' clocks are right:
        /// for a node whose report a leader with a clock far ahead stamped (refused otherwise).
        /// The node is then made a member only once it has reported again
        #[arg(long)]
        drop_report_time: bool,
    },
}

#[derive(Args, Debug)]
struct NameArg {
    #[arg(value_parser = parse_name)]
    name: Name,
}

/// What every kind has.
#[derive(Subcommand, Debug)]
enum Crud {
    List,
    #[command(visible_alias = "show")]
    Get(NameArg),
    Delete(NameArg),
}

#[derive(Subcommand, Debug)]
enum NodeCmd {
    #[command(flatten)]
    Crud(Crud),
    /// Make a one-time renewal token for a node whose certificate has expired (see `torngatd
    /// renew`): written to a new file only you can read, never printed
    RenewalToken {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// The file to write it to: made with mode 0600, refused if it exists
        #[arg(long, value_parser = path_arg())]
        out: PathBuf,
        /// Lifetime in seconds (default 24 hours, at most 7 days)
        #[arg(long)]
        ttl_seconds: Option<u64>,
    },
    /// Set the roles of a node (controller, compute, storage, gateway, standby-controller),
    /// replacing its roles: a node that joined has none and gets no instance until it has
    /// `compute`. `none` removes all roles. Removing `compute` places nothing more on the node and
    /// stops nothing: its removal waits for its instances to stop or go (`torngat node removals`),
    /// or for a force (`torngat node force-remove`). Giving `compute` back cancels it, refused
    /// while a force waits or once it started. `standby-controller` makes the node a non-voting member of the
    /// store (shown as `status.member`); `controller` on another node than the first makes it a
    /// controller that takes the keys a leader needs, then votes
    SetRoles {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Comma-separated role names, or `none`
        #[arg(value_parser = parse_roles)]
        roles: Roles,
        /// The address other members reach the node's peer listener at (`ip` or `ip:port`, port
        /// 7445 by default), when a role makes it a member of the store. Default: the address
        /// its control connection comes from
        #[arg(long, value_parser = parse_peer_address)]
        peer_address: Option<std::net::SocketAddr>,
    },
    /// List the removals of roles from nodes that are not over (state, since when, when they are
    /// shown failed, what the node reports), of every node or of one; with --ended, those that
    /// ended (how, when, by which administrator's key, what may remain on the machine)
    Removals {
        #[arg(value_parser = parse_name)]
        node: Option<Name>,
        #[arg(long)]
        ended: bool,
    },
    /// Force the removal of a role from a node: stop waiting for the node to report it removed.
    /// For controller and standby-controller, nothing is erased on the node: it may still hold a
    /// copy of the store and its member keys, and a former controller the cluster CA's key and
    /// the platform key (not revoked); run `torngatd member reset` there, or wipe it. For compute,
    /// after the wait (`--wait`, 60 minutes by default) every guest still on the node is asked to
    /// shut down, gets 120 s, and is then stopped; an instance with disks on the node waits for it.
    /// Shows what may remain, or the instances it stops, and asks you to type the node's name
    ForceRemove {
        #[arg(value_parser = parse_name)]
        node: Name,
        /// controller, standby-controller or compute
        #[arg(value_parser = parse_role)]
        role: torngat_api::node::Role,
        /// For compute: how long the removal goes on waiting before the force starts, from now:
        /// `0` (at once) to `24h`, in seconds or with `s`, `m` or `h`. Default 60 minutes. Given
        /// again before the force started, it replaces the wait
        #[arg(long, value_parser = parse_wait)]
        wait: Option<u64>,
        /// Confirm without a terminal: the node's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
        /// Clear the node's stored report time first, once the controllers' clocks are right:
        /// for a node whose report a leader with a clock far ahead stamped (refused otherwise).
        /// The node is then made a member only once it has reported again
        #[arg(long)]
        drop_report_time: bool,
    },
    /// Withdraw the force of the removal of compute from a node while it waits: the removal goes
    /// on as a normal one (nothing is stopped), and compute can be given back. Refused once the
    /// force has started
    WithdrawForce {
        #[arg(value_parser = parse_name)]
        node: Name,
    },
    /// Register a node before it joins, with the roles and labels it receives at its join (used up
    /// by that join). The automatic setup does not decide its roles: without --roles it gets
    /// none. Only a join token made for this name (`node` set) can join it. Refused for a node
    /// that exists: use `set-roles` and `set-labels`
    Register {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Comma-separated among compute, storage and gateway, or `none` (the default)
        #[arg(long, value_parser = parse_roles, default_value = "none")]
        roles: Roles,
        /// A label `key=value`; repeat for more
        #[arg(long = "label", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// List the nodes registered in advance that have not joined yet
    Registrations,
    /// Delete the registration of a node that has not joined yet
    Unregister {
        #[arg(value_parser = parse_name)]
        name: Name,
    },
    /// Replace the labels of a node: `key=value` ..., or `none` to remove them all. Nothing
    /// decides from a node's labels in this release
    SetLabels {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// `key=value` ..., or `none`
        #[arg(required = true, num_args = 1..)]
        labels: Vec<String>,
    },
    /// Set the host OS image version a node is meant to run (`year.release.revision`), or `none`
    /// to clear it. The target is recorded and shown; it does not install anything: the node's
    /// `torngatd host-update stage` writes an image only when it is exactly this version
    SetHostVersion {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// A release version such as 2026.2.0, or `none`
        version: String,
    },
    /// Stop placing new work on a node (new instances and image imports), or with --role compute
    /// new instances only. Nothing on the node is stopped or moved. The role's setting goes with
    /// the role when it is taken away
    Ineligible {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// compute: close the role, not the node
        #[arg(long, value_parser = parse_role)]
        role: Option<torngat_api::node::Role>,
    },
    /// Place new work on a node again, or with --role compute on its compute role again
    Eligible {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// compute: open the role, not the node
        #[arg(long, value_parser = parse_role)]
        role: Option<torngat_api::node::Role>,
    },
}

#[derive(Subcommand, Debug)]
enum BootCmd {
    /// Show the setting (`/v1/platform/settings/boot`)
    Show,
    /// Accept a Secure Boot certificate in a list (key rotation: add the new certificate before
    /// any node boots with it, remove the old one once none does)
    AddSigner(AddSignerArgs),
    /// Stop accepting a Secure Boot certificate in a list
    RemoveSigner(SignerArgs),
    /// Whether nodes must prove their boot to join (`true` or `false`)
    SetRequired {
        #[arg(action = clap::ArgAction::Set)]
        required: bool,
    },
}

/// `boot add-signer`: the certificate file only, its SHA-256 computed here, so that nothing
/// typed in is ever taken, kept and shown as a signer (owner's decision Q451 c, #257).
#[derive(Args, Debug)]
struct AddSignerArgs {
    /// pk, kek or db: certificates accepted in the firmware's list of that name; boot:
    /// certificates accepted to verify boot components (boot loader, kernel image, option ROMs)
    #[arg(value_enum)]
    list: SignerList,
    /// The certificate, a PEM or DER file
    #[arg(long, value_parser = path_arg())]
    cert: PathBuf,
}

/// `boot remove-signer`: the certificate file, or the SHA-256 the setting shows.
#[derive(Args, Debug)]
struct SignerArgs {
    /// pk, kek or db: certificates accepted in the firmware's list of that name; boot:
    /// certificates accepted to verify boot components (boot loader, kernel image, option ROMs)
    #[arg(value_enum)]
    list: SignerList,
    /// The certificate, a PEM or DER file
    #[arg(
        long,
        required_unless_present = "sha256",
        conflicts_with = "sha256",
        value_parser = path_arg()
    )]
    cert: Option<PathBuf>,
    /// Or the SHA-256 of its DER encoding, 64 lowercase hex digits
    #[arg(long)]
    sha256: Option<String>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum SignerList {
    Pk,
    Kek,
    Db,
    Boot,
}

impl SignerList {
    fn field(self) -> &'static str {
        match self {
            Self::Pk => "pk",
            Self::Kek => "kek",
            Self::Db => "db",
            Self::Boot => "boot",
        }
    }
}

/// The SHA-256 the boot setting lists a certificate by, given or of the certificate file given.
fn signer_sha256(a: &SignerArgs) -> Result<String, String> {
    if let Some(h) = &a.sha256 {
        if !torngat_api::settings::is_sha256_hex(h) {
            return Err("--sha256: 64 lowercase hex digits".into());
        }
        return Ok(h.clone());
    }
    let Some(path) = &a.cert else {
        return Err("give --cert or --sha256".into());
    };
    cert_sha256(path)
}

/// The SHA-256 of the DER encoding of the one certificate in the PEM or DER file `path`.
fn cert_sha256(path: &std::path::Path) -> Result<String, String> {
    let file = FileArg::given(path.to_path_buf(), "--cert");
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {file}: {e}"))?;
    let der = match torngat_pki::pem_certs(&bytes) {
        Ok(certs) => match <[Vec<u8>; 1]>::try_from(certs) {
            Ok([der]) => der,
            Err(_) => return Err(format!("{file}: one certificate, please")),
        },
        Err(_) => bytes,
    };
    torngat_pki::spki_der(&der).map_err(|_| format!("{file}: not a certificate"))?;
    Ok(torngat_pki::hex_sha256(&der))
}

const BOOT_SETTING: &str = "/v1/platform/settings/boot";

/// The setting at `path`, read; `change` applied; written back whole with the etag read, so that
/// a change made by someone else meanwhile is refused (`409`) rather than lost. The setting as
/// stored after.
async fn change_setting(
    c: &Client,
    path: &str,
    change: impl FnOnce(&mut Value) -> Result<(), String>,
) -> Result<Value, String> {
    let mut setting = parse(&c.request("GET", path, None).await?)?;
    change(&mut setting)?;
    let body = serde_json::to_vec(&setting).map_err(|e| e.to_string())?;
    parse(&c.request("PUT", path, Some(body)).await?)
}

/// The boot setting, changed by [`change_setting`]. Prints it, and says when it refuses every
/// join.
async fn change_boot(
    c: &Client,
    change: impl FnOnce(&mut Value) -> Result<(), String>,
) -> Result<(), String> {
    print_boot(&change_setting(c, BOOT_SETTING, change).await?);
    Ok(())
}

/// Prints the boot setting, and on standard error what is wrong with it if it is required and
/// refuses every join.
fn print_boot(setting: &Value) {
    print_json(setting);
    if let Ok(s) = serde_json::from_value::<torngat_api::settings::BootSettings>(setting.clone())
        && let Some(problem) = s.problem()
    {
        eprintln!("note: {problem}");
    }
}

/// Adds (`add`) or removes the signer `hash` in the boot setting's `list`.
async fn change_signer(
    c: &Client,
    list: SignerList,
    hash: String,
    add: bool,
) -> Result<(), String> {
    let field = list.field();
    change_boot(c, |setting| {
        let list = setting
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .ok_or("the boot setting has no such list")?;
        let at = list.iter().position(|v| v.as_str() == Some(&hash));
        match (add, at) {
            (true, None) => list.extend([json!(hash)]),
            (false, Some(i)) => {
                list.remove(i);
            }
            // Neither message repeats the hash: given to remove-signer, it could be a key in hex
            // pasted by mistake.
            (true, Some(_)) => {
                return Err(format!("that certificate is already accepted in {field}"));
            }
            (false, None) => return Err(format!("that certificate is not accepted in {field}")),
        }
        Ok(())
    })
    .await
}

/// The roles of `node set-roles`, checked against the names the API knows.
#[derive(Clone, Debug)]
struct Roles(Vec<torngat_api::node::Role>);

/// `key=value`, a label (checked by the API, as every object's).
fn parse_label(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_owned(), v.to_owned())),
        _ => Err("a label is key=value".into()),
    }
}

/// The labels of `set-labels`: `key=value` ..., or the one word `none` for no label.
fn labels_arg(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, String> {
    if args == ["none"] {
        return Ok(Default::default());
    }
    let labels: Vec<_> = args
        .iter()
        .map(|a| parse_label(a))
        .collect::<Result<_, _>>()?;
    label_map(&labels)
}

/// `labels` as one map; a key given twice is refused, rather than the last one taken.
fn label_map(
    labels: &[(String, String)],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in labels {
        if map.insert(k.clone(), v.clone()).is_some() {
            return Err("a label key is given twice".into());
        }
    }
    Ok(map)
}

fn parse_roles(s: &str) -> Result<Roles, String> {
    if s == "none" {
        return Ok(Roles(Vec::new()));
    }
    s.split(',')
        .map(|r| {
            serde_json::from_value(json!(r)).map_err(|_| {
                let known: Vec<String> = torngat_api::node::Role::ALL
                    .iter()
                    .filter_map(|r| serde_json::to_value(r).ok())
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                // The value is not repeated: it could be key text pasted by mistake.
                format!("an unknown role: {}, or none", known.join(", "))
            })
        })
        .collect::<Result<_, _>>()
        .map(Roles)
}

/// One role by its name.
fn parse_role(s: &str) -> Result<torngat_api::node::Role, String> {
    match parse_roles(s)?.0.as_slice() {
        [r] => Ok(*r),
        _ => Err("one role".into()),
    }
}

/// What `set-roles` tells of the removals of the node's roles that are not over (a member role
/// taken away starts one): each one's state, and the command that shows where it is. Cleaned for
/// the terminal.
fn removal_notes(answer: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<Value>(answer) else {
        return Vec::new();
    };
    let node = output::field(&v, "/metadata/name");
    v.pointer("/status/role_removals")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|r| {
            output::sanitize(
                format!(
                    "node {node}: the removal of its role {} is {} (`torngat node removals {node}` \
                     shows where it is)",
                    output::field(r, "/role"),
                    output::field(r, "/state").replace('_', " ")
                )
                .as_bytes(),
            )
        })
        .collect()
}

/// What `set-roles`, `eligible` and `ineligible` tell of the node's roles after the change (#167 PR
/// 6): each one's placement and health, on standard error ([`output::role_lines`]).
fn role_notes(answer: &[u8]) {
    for line in role_note_lines(answer) {
        eprintln!("{line}");
    }
}

/// The lines of [`role_notes`]: none for an answer that is not JSON.
fn role_note_lines(answer: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<Value>(answer) else {
        return Vec::new();
    };
    let node = output::sanitize(output::field(&v, "/metadata/name").as_bytes());
    output::role_lines(&v)
        .into_iter()
        .map(|line| format!("node {node}: {line}"))
        .collect()
}

/// What `set-roles` tells when the node's member address was not given: the one recorded for a
/// member still `adding` (by default the address the node's connection to the controller comes
/// from, as the controller sees it), so that an address seen through address translation or a
/// proxy is noticed while it can still be corrected. `None` for any other answer.
fn member_address_note(answer: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(answer).ok()?;
    let m = v.pointer("/status/member")?;
    if m.get("state")?.as_str()? != "adding" {
        return None;
    }
    let address = m.get("address")?.as_str()?;
    let id = m.get("id")?.as_u64()?;
    let node = v.pointer("/metadata/name")?.as_str()?;
    Some(output::sanitize(
        format!(
            "member {id} of the store, recorded at {address} (unless given, the address the node's \
             connection to the controller comes from); if the other members reach it elsewhere, \
             correct it while it is adding: torngat node set-roles {node} <roles> --peer-address \
             <ip[:port]>"
        )
        .as_bytes(),
    ))
}

// A member's peer address: `ip:port`, or `ip` at the peer port (the API's rule).
use torngat_api::node::parse_peer_address;

#[derive(Subcommand, Debug)]
enum PoolCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Node that holds the storage
        #[arg(long, value_parser = parse_name)]
        node: Name,
        #[arg(long, value_enum)]
        driver: Driver,
        /// Volume group or ZFS pool name
        #[arg(long)]
        source: String,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum Driver {
    Lvm,
    Zfs,
}

#[derive(Subcommand, Debug)]
enum TypeCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Pool behind the type (repeatable)
        #[arg(long = "pool", required = true, value_parser = parse_name)]
        pools: Vec<Name>,
        #[arg(long)]
        description: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum VolumeCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Volume type
        #[arg(long = "type", value_parser = parse_name)]
        volume_type: Name,
        #[arg(long)]
        size_gib: u64,
    },
    /// Grow a volume
    Resize {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[arg(long)]
        size_gib: u64,
    },
}

#[derive(Subcommand, Debug)]
enum InstanceCmd {
    #[command(flatten)]
    Crud(Crud),
    Create(Box<InstanceCreate>),
    Start(NameArg),
    Stop(NameArg),
    /// Print the end of the serial console log
    Console {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// How much of the end to print
        #[arg(long)]
        bytes: Option<u32>,
    },
}

#[derive(Args, Debug)]
struct InstanceCreate {
    #[arg(value_parser = parse_name)]
    name: Name,
    #[arg(long)]
    vcpus: u32,
    #[arg(long)]
    memory_mib: u64,
    /// Volume type of the boot disk
    #[arg(long, value_parser = parse_name, requires = "boot_size_gib")]
    boot_type: Option<Name>,
    #[arg(long, requires = "boot_type")]
    boot_size_gib: Option<u64>,
    /// Image the boot disk is copied from
    #[arg(long, value_parser = parse_name, requires = "boot_type")]
    image: Option<Name>,
    /// The image is the platform's, not the project's
    #[arg(long, requires = "image")]
    platform_image: bool,
    /// Existing volume to attach (repeatable)
    #[arg(long = "disk", value_parser = parse_name)]
    disks: Vec<Name>,
    /// File of SSH public keys for the guest (repeatable)
    #[arg(long = "ssh-key-file", value_parser = path_arg())]
    ssh_key_files: Vec<PathBuf>,
    /// Create it stopped
    #[arg(long)]
    stopped: bool,
}

#[derive(Args, Debug)]
struct ImageArgs {
    /// The platform's images, not the project's (which need --project)
    #[arg(long, global = true)]
    platform: bool,
    #[command(subcommand)]
    cmd: ImageCmd,
}

#[derive(Subcommand, Debug)]
enum ImageCmd {
    #[command(flatten)]
    Crud(Crud),
    /// Import an image from an https URL
    #[command(alias = "create")]
    Import(ImageImport),
}

#[derive(Args, Debug)]
struct ImageImport {
    #[arg(value_parser = parse_name)]
    name: Name,
    /// https:// URL of the file
    #[arg(long)]
    url: String,
    /// Expected SHA-256 of the file, lowercase hex
    #[arg(long, conflicts_with = "sha512", required_unless_present = "sha512")]
    sha256: Option<String>,
    /// Expected SHA-512 of the file, lowercase hex
    #[arg(long)]
    sha512: Option<String>,
    /// Volume type that keeps the image
    #[arg(long = "type", value_parser = parse_name)]
    volume_type: Name,
    #[arg(long)]
    description: Option<String>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum NetKind {
    /// A network of the project (needs --project)
    Project,
    /// What a node's uplink carries
    Host,
    /// A network outside the platform that instances can be on
    Provider,
}

#[derive(Args, Debug)]
struct NetworkArgs {
    /// Which networks
    #[arg(long, global = true, value_enum, default_value = "project")]
    kind: NetKind,
    #[command(subcommand)]
    cmd: NetworkCmd,
}

#[derive(Subcommand, Debug)]
enum NetworkCmd {
    #[command(flatten)]
    Crud(Crud),
    /// Create a network; the options that apply depend on --kind
    Create(Box<NetworkCreate>),
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum Role {
    Platform,
    Storage,
    Provider,
    Tenant,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum PoolKind {
    External,
    Internal,
}

/// Options of every kind of network. Each kind takes some; `NetworkCreate::body` refuses the others.
#[derive(Args, Debug)]
struct NetworkCreate {
    #[arg(value_parser = parse_name)]
    name: Name,
    /// host: node that has the uplink
    #[arg(long, value_parser = parse_name)]
    node: Option<Name>,
    /// host: NIC or bond on the node
    #[arg(long)]
    uplink: Option<String>,
    /// host, provider: VLAN id (untagged without)
    #[arg(long)]
    vlan: Option<u16>,
    /// host: MTU (default 1500)
    #[arg(long)]
    mtu: Option<u32>,
    /// host: what the uplink carries (repeatable)
    #[arg(long = "role", value_enum)]
    roles: Vec<Role>,
    /// host (provider role), provider: physical network
    #[arg(long, value_parser = parse_name)]
    physnet: Option<Name>,
    /// provider, project (private): addresses, a.b.c.d/n
    #[arg(long, value_parser = parse_cidr)]
    cidr: Option<Cidr>,
    /// provider: gateway, inside the CIDR
    #[arg(long)]
    gateway: Option<Ipv4Addr>,
    /// provider: first address given to instances
    #[arg(long)]
    first: Option<Ipv4Addr>,
    /// provider: last address given to instances
    #[arg(long)]
    last: Option<Ipv4Addr>,
    /// provider: whether the addresses reach outside your networks
    #[arg(long, value_enum)]
    pool_scope: Option<PoolKind>,
    /// provider: projects may put instances on it
    #[arg(long)]
    tenants: bool,
    /// provider: private networks go out by it
    #[arg(long)]
    egress: bool,
    /// provider: name server for DHCP (repeatable, at most 3)
    #[arg(long = "dns")]
    dns: Vec<Ipv4Addr>,
    /// project: use this provider network instead of private addresses
    #[arg(long, value_parser = parse_name)]
    provider_network: Option<Name>,
}

const DEFAULT_MTU: u32 = 1500;

impl NetworkCreate {
    /// The options that were given, by flag.
    fn given(&self) -> impl Iterator<Item = &'static str> {
        [
            ("--node", self.node.is_some()),
            ("--uplink", self.uplink.is_some()),
            ("--vlan", self.vlan.is_some()),
            ("--mtu", self.mtu.is_some()),
            ("--role", !self.roles.is_empty()),
            ("--physnet", self.physnet.is_some()),
            ("--cidr", self.cidr.is_some()),
            ("--gateway", self.gateway.is_some()),
            ("--first", self.first.is_some()),
            ("--last", self.last.is_some()),
            ("--pool-scope", self.pool_scope.is_some()),
            ("--tenants", self.tenants),
            ("--egress", self.egress),
            ("--dns", !self.dns.is_empty()),
            ("--provider-network", self.provider_network.is_some()),
        ]
        .into_iter()
        .filter_map(|(flag, set)| set.then_some(flag))
    }

    /// The request body for a network of `kind`, checked as the API checks it.
    fn body(&self, kind: NetKind) -> Result<Value, String> {
        let (allowed, what): (&[&str], _) = match kind {
            NetKind::Host => (
                &[
                    "--node",
                    "--uplink",
                    "--vlan",
                    "--mtu",
                    "--role",
                    "--physnet",
                ],
                "a host network",
            ),
            NetKind::Provider => (
                &[
                    "--physnet",
                    "--vlan",
                    "--cidr",
                    "--gateway",
                    "--first",
                    "--last",
                    "--pool-scope",
                    "--tenants",
                    "--egress",
                    "--dns",
                ],
                "a provider network",
            ),
            NetKind::Project => (&["--cidr", "--provider-network"], "a network of a project"),
        };
        if let Some(flag) = self.given().find(|f| !allowed.contains(f)) {
            return Err(format!("{flag} does not apply to {what}"));
        }
        let spec = match kind {
            NetKind::Host => self.host_spec()?,
            NetKind::Provider => self.provider_spec()?,
            NetKind::Project => self.project_spec()?,
        };
        Ok(json!({"spec": spec}))
    }

    fn host_spec(&self) -> Result<Value, String> {
        let spec = HostNetworkSpec {
            node: need(&self.node, "--node")?,
            uplink: need(&self.uplink, "--uplink")?,
            vlan: self.vlan,
            mtu: self.mtu.unwrap_or(DEFAULT_MTU),
            roles: self
                .roles
                .iter()
                .map(|r| match r {
                    Role::Platform => TrafficRole::Platform,
                    Role::Storage => TrafficRole::Storage,
                    Role::Provider => TrafficRole::Provider,
                    Role::Tenant => TrafficRole::Tenant,
                })
                .collect(),
            physnet: self.physnet.clone(),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }

    fn provider_spec(&self) -> Result<Value, String> {
        let spec = ProviderNetworkSpec {
            physnet: need(&self.physnet, "--physnet")?,
            vlan: self.vlan,
            pool: IpPool {
                scope: match need(&self.pool_scope, "--pool-scope")? {
                    PoolKind::External => PoolScope::External,
                    PoolKind::Internal => PoolScope::Internal,
                },
                cidr: need(&self.cidr, "--cidr")?,
                gateway: need(&self.gateway, "--gateway")?,
                first: need(&self.first, "--first")?,
                last: need(&self.last, "--last")?,
            },
            tenants: self.tenants,
            egress: self.egress,
            dns: self.dns.clone(),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }

    fn project_spec(&self) -> Result<Value, String> {
        let spec = match (self.cidr, &self.provider_network) {
            (Some(cidr), None) => NetworkSpec::Private { cidr },
            (None, Some(network)) => NetworkSpec::Provider {
                network: network.clone(),
            },
            _ => return Err("give --cidr (a private network) or --provider-network".into()),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }
}

fn need<T: Clone>(v: &Option<T>, flag: &str) -> Result<T, String> {
    v.clone().ok_or_else(|| format!("{flag} is required"))
}

fn parse_cidr(s: &str) -> Result<Cidr, String> {
    Cidr::parse(s).map_err(|e| e.to_string())
}

/// The body of an image import, checked as the API checks it.
fn image_body(a: &ImageImport) -> Result<Value, String> {
    let checksum = match (&a.sha256, &a.sha512) {
        (Some(h), None) => Checksum::Sha256(h.clone()),
        (None, Some(h)) => Checksum::Sha512(h.clone()),
        _ => return Err("give --sha256 or --sha512".into()),
    };
    let spec = ImageSpec {
        source: ImageSource {
            url: Some(a.url.clone()),
            checksum,
        },
        volume_type: a.volume_type.clone(),
        description: a.description.clone().unwrap_or_default(),
    };
    spec.validate().map_err(|e| e.to_string())?;
    let spec = serde_json::to_value(&spec).map_err(|e| e.to_string())?;
    Ok(json!({"spec": spec}))
}

fn parse_name(s: &str) -> Result<Name, NameError> {
    Name::new(s)
}

/// `ORG/PROJECT` as the path of the project.
fn project_path(project: Option<&str>) -> Result<String, String> {
    let p = project.ok_or("this command needs --project ORG/PROJECT (or TORNGAT_PROJECT)")?;
    let bad = || "--project must be ORG/PROJECT, with valid names".to_string();
    let (o, p) = p.split_once('/').ok_or_else(bad)?;
    let (o, p) = (
        Name::new(o).map_err(|_| bad())?,
        Name::new(p).map_err(|_| bad())?,
    );
    Ok(format!("/v1/orgs/{o}/projects/{p}"))
}

struct Kind {
    /// Collection path under the platform or project.
    collection: &'static str,
    id_param: &'static str,
    project: bool,
    columns: &'static Columns,
}

const NODE_REGISTRATION: Kind = Kind {
    collection: "nodeRegistrations",
    id_param: "node_registration_id",
    project: false,
    columns: &output::NODE_REGISTRATIONS,
};
const NODE: Kind = Kind {
    collection: "nodes",
    id_param: "node_id",
    project: false,
    columns: &output::NODES,
};
const POOL: Kind = Kind {
    collection: "storagePools",
    id_param: "storage_pool_id",
    project: false,
    columns: &output::POOLS,
};
const VOLUME_TYPE: Kind = Kind {
    collection: "volumeTypes",
    id_param: "volume_type_id",
    project: false,
    columns: &output::VOLUME_TYPES,
};
const VOLUME: Kind = Kind {
    collection: "volumes",
    id_param: "volume_id",
    project: true,
    columns: &output::VOLUMES,
};
const INSTANCE: Kind = Kind {
    collection: "instances",
    id_param: "instance_id",
    project: true,
    columns: &output::INSTANCES,
};

const PLATFORM_IMAGE: Kind = Kind {
    collection: "images",
    id_param: "image_id",
    project: false,
    columns: &output::IMAGES,
};
const IMAGE: Kind = Kind {
    project: true,
    ..PLATFORM_IMAGE
};
const HOST_NETWORK: Kind = Kind {
    collection: "hostNetworks",
    id_param: "host_network_id",
    project: false,
    columns: &output::HOST_NETWORKS,
};
const PROVIDER_NETWORK: Kind = Kind {
    collection: "providerNetworks",
    id_param: "provider_network_id",
    project: false,
    columns: &output::PROVIDER_NETWORKS,
};
const NETWORK: Kind = Kind {
    collection: "networks",
    id_param: "network_id",
    project: true,
    columns: &output::NETWORKS,
};

impl Kind {
    fn collection_path(&self, project: Option<&str>) -> Result<String, String> {
        let base = if self.project {
            project_path(project)?
        } else {
            "/v1/platform".to_string()
        };
        Ok(format!("{base}/{}", self.collection))
    }

    fn item_path(&self, project: Option<&str>, name: &Name) -> Result<String, String> {
        Ok(format!("{}/{name}", self.collection_path(project)?))
    }
}

// ---------- request bodies ----------

fn pool_body(node: &Name, driver: Driver, source: &str) -> Value {
    let driver = match driver {
        Driver::Lvm => "lvm",
        Driver::Zfs => "zfs",
    };
    json!({"spec": {"node": node, "driver": driver, "source": source}})
}

fn type_body(pools: &[Name], description: Option<&str>) -> Value {
    let mut spec = json!({"pools": pools});
    if let Some(d) = description {
        spec["description"] = json!(d);
    }
    json!({"spec": spec})
}

fn volume_body(volume_type: &Name, size_gib: u64) -> Value {
    json!({"spec": {"volume_type": volume_type, "size_gib": size_gib}})
}

/// The instance's spec, checked as the API checks it.
fn instance_spec(a: &InstanceCreate, ssh_keys: Vec<String>) -> Result<InstanceSpec, String> {
    let boot_disk = match (&a.boot_type, a.boot_size_gib) {
        (Some(t), Some(size)) => Some(BootDisk {
            volume_type: t.clone(),
            size_gib: size,
            keep: false,
            image: a.image.as_ref().map(|name| ImageRef {
                name: name.clone(),
                platform: a.platform_image,
            }),
        }),
        _ => None,
    };
    let spec = InstanceSpec {
        vcpus: a.vcpus,
        memory_mib: a.memory_mib,
        capabilities: Default::default(),
        power_state: if a.stopped {
            PowerState::Stopped
        } else {
            PowerState::Running
        },
        claims: Vec::new(),
        boot_disk,
        disks: a
            .disks
            .iter()
            .map(|v| DiskRef { volume: v.clone() })
            .collect(),
        interfaces: Vec::new(),
        ssh_keys,
        user_data: None,
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

fn instance_body(a: &InstanceCreate, ssh_keys: Vec<String>) -> Result<Value, String> {
    let spec = serde_json::to_value(instance_spec(a, ssh_keys)?).map_err(|e| e.to_string())?;
    Ok(json!({"spec": spec}))
}

/// The keys in a file: one per line, blank lines and `#` comments skipped.
fn parse_ssh_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// A `PATCH` body from an object that was read: its etag, and its spec after `change`. The spec
/// stays a plain value, so that fields this client does not know are sent back unchanged.
fn update_body(obj: &Value, change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let etag = obj
        .pointer("/metadata/etag")
        .and_then(Value::as_str)
        .ok_or("the object has no etag")?;
    let mut spec = obj.get("spec").cloned().ok_or("the object has no spec")?;
    change(&mut spec);
    Ok(json!({"etag": etag, "spec": spec}))
}

/// Sets in a node's spec its own placement (`role` absent) or that of `role`: `ineligible`, or
/// `eligible` as the API takes it, the field left out (it is not written when `eligible`, and the
/// API's strict reader refuses a field it would not write back).
fn set_placement(spec: &mut Value, role: Option<torngat_api::node::Role>, eligible: bool) {
    let Some(fields) = spec.as_object_mut() else {
        return;
    };
    match role {
        None if eligible => {
            fields.remove("placement");
        }
        None => {
            fields.insert("placement".into(), json!("ineligible"));
        }
        Some(role) => {
            let entries = fields.entry("role_placement").or_insert_with(|| json!({}));
            if let Some(entries) = entries.as_object_mut() {
                if eligible {
                    entries.remove(role.name());
                } else {
                    entries.insert(role.name().into(), json!("ineligible"));
                }
            }
            if entries.as_object().is_some_and(serde_json::Map::is_empty) {
                fields.remove("role_placement");
            }
        }
    }
}

// ---------- calls ----------

fn parse(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|_| "the answer is not JSON".to_string())
}

fn print(text: &str) {
    // A closed pipe (`| head`) is not an error worth reporting.
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn print_json(v: &Value) {
    print(&format!("{}\n", output::pretty_json(v)));
}

/// Percent-encodes a query value.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn list_all(c: &Client, path: &str) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let mut url = format!("{path}?page_size={PAGE_SIZE}");
        if let Some(t) = &token {
            let _ = write!(url, "&page_token={}", encode(t));
        }
        let mut page = parse(&c.request("GET", &url, None).await?)?;
        if let Some(Value::Array(a)) = page.get_mut("items") {
            items.append(a);
        }
        match page.get("next_page_token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => token = Some(t.to_string()),
            _ => return Ok(items),
        }
    }
}

async fn crud(c: &Client, kind: &Kind, cli: &Cli, cmd: &Crud) -> Result<(), String> {
    let project = cli.project.as_deref();
    match cmd {
        Crud::List => {
            let items = list_all(c, &kind.collection_path(project)?).await?;
            if cli.output == Some(Format::Json) {
                print_json(&Value::Array(items));
            } else {
                print(&output::render(kind.columns, &items));
            }
        }
        Crud::Get(a) => {
            let path = kind.item_path(project, &a.name)?;
            print_json(&parse(&c.request("GET", &path, None).await?)?);
        }
        Crud::Delete(a) => {
            let path = kind.item_path(project, &a.name)?;
            answer(&c.request("DELETE", &path, None).await?);
        }
    }
    Ok(())
}

async fn create(
    c: &Client,
    kind: &Kind,
    cli: &Cli,
    name: &Name,
    body: Value,
) -> Result<(), String> {
    let path = format!(
        "{}?{}={name}",
        kind.collection_path(cli.project.as_deref())?,
        kind.id_param
    );
    answer(
        &c.request("POST", &path, Some(body.to_string().into_bytes()))
            .await?,
    );
    Ok(())
}

/// What `instance delete` says of the operation it got: an instance on a node stays, being
/// deleted, until its node has stopped it; one that was on none is gone at once.
fn instance_delete_text(name: &Name, op: &Value) -> String {
    let id = op["id"].as_str().unwrap_or("?");
    let text = if op["done"] == true && op["error"].is_null() {
        format!("instance {name} removed at once (operation {id}, done)")
    } else {
        let wait = op["message"]
            .as_str()
            .map(|m| format!(": {m}"))
            .unwrap_or_default();
        format!(
            "instance {name} is being deleted (operation {id}{wait}); follow it with: \
             torngat api GET /v1/operations/{id}"
        )
    };
    output::sanitize(text.as_bytes())
}

/// What a change answered (an operation, an object), if anything.
fn answer(body: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<Value>(body)
        && !v.is_null()
    {
        print_json(&v);
    }
}

/// Reads an object, changes its spec and sends it back with its etag; again if someone else
/// changed it meanwhile (`409`).
async fn patch_spec(c: &Client, path: &str, change: impl Fn(&mut Value)) -> Result<(), String> {
    patch_spec_answer(c, path, change).await.map(drop)
}

/// [`patch_spec`], with the server's answer (already printed).
async fn patch_spec_answer(
    c: &Client,
    path: &str,
    change: impl Fn(&mut Value),
) -> Result<Vec<u8>, String> {
    let mut last: Option<ApiError> = None;
    for _ in 0..RMW_TRIES {
        let obj = parse(&c.request("GET", path, None).await?)?;
        let body = update_body(&obj, &change)?;
        match c
            .request("PATCH", path, Some(body.to_string().into_bytes()))
            .await
        {
            Ok(out) => {
                answer(&out);
                return Ok(out);
            }
            Err(e) if e.status == 409 => last = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.map_or_else(|| "no tries".to_string(), String::from))
}

/// Replaces the labels of the object at `path`, with the etag read; read again if someone else
/// changed it meanwhile (`409`).
async fn set_labels(
    c: &Client,
    path: &str,
    labels: &std::collections::BTreeMap<String, String>,
) -> Result<(), String> {
    let mut last: Option<ApiError> = None;
    for _ in 0..RMW_TRIES {
        let obj = parse(&c.request("GET", path, None).await?)?;
        let etag = obj
            .pointer("/metadata/etag")
            .and_then(Value::as_str)
            .ok_or("the object has no etag")?;
        let body = json!({"etag": etag, "labels": labels});
        match c
            .request("PATCH", path, Some(body.to_string().into_bytes()))
            .await
        {
            Ok(out) => {
                answer(&out);
                return Ok(());
            }
            Err(e) if e.status == 409 => last = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.map_or_else(|| "no tries".to_string(), String::from))
}

/// `level show`, `level hold`, `level unhold`: the answer is the level as stored after.
async fn level(c: &Client, cmd: &LevelCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/level";
    let out = match cmd {
        LevelCmd::Show => c.request("GET", PATH, None).await?,
        LevelCmd::Hold | LevelCmd::Unhold => {
            let body = json!({"hold": matches!(cmd, LevelCmd::Hold)});
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `streams show`, `streams leader`, `streams voters`: the answer is the setting as stored after.
async fn streams(c: &Client, cmd: &StreamsCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/nodestreams";
    let out = match cmd {
        StreamsCmd::Show => c.request("GET", PATH, None).await?,
        StreamsCmd::Leader | StreamsCmd::Voters => {
            let streams = if matches!(cmd, StreamsCmd::Voters) {
                "voters"
            } else {
                "leader"
            };
            let body = json!({ "streams": streams });
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `new-nodes show`, `new-nodes set-roles`: the answer is the setting as stored after.
async fn new_nodes(c: &Client, cmd: &NewNodesCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/newnodes";
    let out = match cmd {
        NewNodesCmd::Show => c.request("GET", PATH, None).await?,
        NewNodesCmd::SetRoles { roles } => {
            let body = json!({ "roles": roles.0 });
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `node-writes show`, `node-writes set`: the answer is the setting as stored after. The bounds
/// are checked by the API.
async fn node_writes(c: &Client, cmd: &NodeWritesCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/nodewrites";
    let out = match cmd {
        NodeWritesCmd::Show => parse(&c.request("GET", PATH, None).await?)?,
        NodeWritesCmd::Set(set) => {
            change_setting(c, PATH, |setting| node_writes_change(setting, set)).await?
        }
    };
    print_json(&out);
    Ok(())
}

/// The `PUT` body of `node-writes set` from the answer of `GET`: the fields the setting stores
/// (those `defaults` does not name), the etag, then `set` applied. A field left out of the body is
/// the default (#158), so a field the answer names a default stays one unless `set` gives it.
fn node_writes_change(setting: &mut Value, set: &NodeWritesSet) -> Result<(), String> {
    let o = setting
        .as_object_mut()
        .ok_or("the node write budget setting is not a JSON object")?;
    let defaults = o.remove("defaults").unwrap_or(Value::Null);
    for name in defaults.as_array().into_iter().flatten() {
        o.remove(name.as_str().ok_or("a default is not named by a string")?);
    }
    for (given, name, to_default) in [
        (
            set.writes_per_second.map(|n| json!(n)),
            "writes_per_second",
            set.default_writes_per_second,
        ),
        (set.burst.map(|n| json!(n)), "burst", set.default_burst),
        (
            set.mode.as_ref().map(|m| json!(m)),
            "mode",
            set.default_mode,
        ),
    ] {
        if let Some(v) = given {
            o.insert(name.into(), v);
        } else if to_default {
            o.remove(name);
        }
    }
    Ok(())
}

/// Prints the client's version and, if the server answers, the server's.
async fn version(cli: &Cli) {
    use torngat_api::version::{NAME, VERSION, VersionInfo};
    let server = async {
        let c = Client::new(&cli.api, &key_file(cli)?, &ca_file(cli))?;
        let body = c.request("GET", "/v1/version", None).await?;
        serde_json::from_slice::<VersionInfo>(&body).map_err(|e| e.to_string())
    }
    .await
    .map_err(|e: String| output::sanitize(e.as_bytes()).replace(['\n', '\t'], " "));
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

/// `~/.config/torngat/<file>`, the default place of the administrator's key and CA files.
fn config_file(file: &str) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or("HOME is not set: give the file's path")?;
    Ok(PathBuf::from(home).join(".config/torngat").join(file))
}

/// --ca-file, or its default: `~/.config/torngat/ca.pem` if it exists, else the node's copy.
fn ca_file(cli: &Cli) -> FileArg {
    match &cli.ca_file {
        Some(p) => FileArg::given(p.clone(), "--ca-file or TORNGAT_CA_FILE"),
        None => FileArg::default(
            config_file("ca.pem")
                .ok()
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(http::DEFAULT_CA_FILE)),
        ),
    }
}

/// --key-file, or its default.
fn key_file(cli: &Cli) -> Result<FileArg, String> {
    match &cli.key_file {
        Some(p) => Ok(FileArg::given(p.clone(), "--key-file or TORNGAT_KEY_FILE")),
        None => config_file("admin.pem").map(FileArg::default),
    }
}

/// Writes `data` to the new file `path` (refused if it exists), only its owner may read it, its
/// directory made first (0700) if missing.
fn write_new_private(file: &FileArg, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = file.path();
    let fail = |e: std::io::Error| format!("cannot write {file}: {e}");
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot make the folder of {file}: {e}"))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(fail)?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| {
        let _ = std::fs::remove_file(path);
        fail(e)
    })
}

/// `admin-key new`: the key never leaves this machine; only its fingerprint is printed.
fn new_admin_key(cli: &Cli, label: &str) -> Result<(), String> {
    let path = key_file(cli)?;
    let (file, fp) = torngat_pki::admin::new_admin_key(label).map_err(|e| e.to_string())?;
    write_new_private(&path, file.as_bytes())?;
    println!("{fp}");
    eprintln!(
        "Administrator key written to {path} (only you can read it; keep a copy safe). Its \
         fingerprint above is what the cluster keeps: torngatd init --admin-key <it>, or torngat \
         admin-key add <name> <it>."
    );
    Ok(())
}

/// The keys the cluster holds, as the API lists them.
async fn admin_keys(c: &Client) -> Result<Vec<AdminKeyEntry>, http::ApiError> {
    let body = c.request("GET", ADMIN_KEYS, None).await?;
    serde_json::from_slice::<AdminKeyList>(&body)
        .map(|l| l.keys)
        .map_err(|e| http::ApiError {
            status: 0,
            text: format!("the answer is not a key list: {e}"),
        })
}

const ADMIN_KEYS: &str = "/v1/platform/adminKeys";

/// How long `admin-key replace` waits before it tries a refused new key again: the API refuses a
/// key not in a list read at most `torngat_apiserver::admin_keys::CACHE_MAX_AGE` (1 s) ago, so a
/// controller other than the one that added the key may refuse it for that long. Keep it above
/// that value.
const NEW_KEY_WAIT: std::time::Duration = std::time::Duration::from_millis(1500);

/// `DELETE` of the key `name`, only if it is the key `fingerprint`.
fn remove_key_path(name: &str, fingerprint: &str) -> String {
    format!("{ADMIN_KEYS}/{name}?fingerprint={fingerprint}")
}

/// `admin-key replace`: each step reads the list again, so that a run cut part-way (or a change
/// of leader) is finished by running it again; the old key is removed only once the new one has
/// made a call, and only if it is still that key. The cluster never holds no key: the API refuses
/// to remove the last one, and the key a request is made with.
async fn replace_admin_key(cli: &Cli, new_key_file: &FileArg, name: &Name) -> Result<(), String> {
    use http::KeyFile;
    let old_key = KeyFile::read(&key_file(cli)?)?;
    let new_key = KeyFile::read(new_key_file)?;
    let old = old_key.fingerprint()?.to_string();
    let new = new_key.fingerprint()?.to_string();
    if old == new {
        return Err("the new key file holds the same key as --key-file".into());
    }
    let ca_file = ca_file(cli);
    // 1. Added, with the old key, unless an earlier run did it. Known afterwards: whether the
    // new key is listed, and under which name (`None`: the old key is refused, not known).
    let c = Client::with_key(&cli.api, old_key, &ca_file)?;
    let listed_as = match admin_keys(&c).await {
        Ok(keys) => {
            match keys.into_iter().find(|k| k.fingerprint == new) {
                Some(k) => Some(k.name),
                None => {
                    let body = AdminKeyEntry {
                        name: name.clone(),
                        fingerprint: new.clone(),
                    };
                    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                    c.request("POST", ADMIN_KEYS, Some(body))
                    .await
                    .map_err(|e| match e.status {
                        // No answer, or the server could not tell: the write may have been made.
                        0 | 500.. => format!(
                            "the new key may or may not have been added ({e}): run this again"
                        ),
                        _ => format!(
                            "the new key was not added ({e}): nothing changed, the old key is kept"
                        ),
                    })?;
                    eprintln!("Added the new key as {name}.");
                    Some(name.clone())
                }
            }
        }
        // The old key no longer opens the API: an earlier run may have gone past step 3.
        Err(e) if e.status == 401 => {
            eprintln!("The old key is refused: going on with the new one.");
            None
        }
        Err(e) => {
            return Err(format!(
                "the key list could not be read with the old key ({e}): nothing changed"
            ));
        }
    };
    // 2. One call with the new key: the new file works. A controller other than the one that
    // added it may refuse it for up to a second (its list of refused keys is that old at most):
    // once refused, it is tried once more.
    let c = Client::with_key(&cli.api, new_key, &ca_file)?;
    let keys = match admin_keys(&c).await {
        Err(e) if e.status == 401 => {
            tokio::time::sleep(NEW_KEY_WAIT).await;
            admin_keys(&c).await
        }
        r => r,
    };
    let keys = keys.map_err(|e| match &listed_as {
        Some(n) => format!(
            "the call with the new key failed ({e}): the old key is kept, and the new one is \
             listed as {n}; run this again, or remove the new one (torngat admin-key remove {n} \
             --fingerprint {new})"
        ),
        None => format!(
            "the call with the new key failed ({e}), and the old key is refused: neither key opens \
             the API from here (check --api and --ca-file; if both were removed, use another \
             administrator key)"
        ),
    })?;
    // 3. The old key removed, with the new one, if it is still there under that fingerprint.
    if let Some(k) = keys.iter().find(|k| k.fingerprint == old) {
        let old_name = &k.name;
        c.request("DELETE", &remove_key_path(old_name.as_str(), &old), None)
            .await
            .map_err(|e| match e.status {
                // No answer, or the server could not tell: the removal may have been made.
                0 | 500.. => format!(
                    "the old key ({old_name}) may or may not have been removed ({e}): run this \
                     again (it reads the key list and goes on from what it finds)"
                ),
                _ => format!(
                    "the old key ({old_name}) was not removed ({e}): both keys are kept; run this \
                     again"
                ),
            })?;
        eprintln!("Removed the old key {old_name}.");
    }
    println!("The cluster now takes the key in {new_key_file} ({new}); the old one is refused.");
    Ok(())
}

/// `torngat api`'s body, from the file given to `--data` or from standard input (`-`), since it is
/// refused when it holds a private key. Only the final buffer is erased when dropped: the copies a
/// reallocation leaves behind, and standard input's own buffer, are not (a file's buffer is sized
/// from its length first, so that it is not reallocated). A body that passes is sent from a plain
/// buffer.
fn api_body(data: Option<&std::path::Path>) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(f) = data else {
        return Ok(None);
    };
    let mut b = zeroize::Zeroizing::new(Vec::new());
    if f.as_os_str() == "-" {
        std::io::stdin()
            .read_to_end(&mut b)
            .map_err(|e| format!("cannot read standard input: {e}"))?;
    } else {
        std::fs::File::open(f)
            .and_then(|mut file| {
                // A size that cannot be reserved is read as it comes.
                let len = file.metadata()?.len();
                let _ = b.try_reserve_exact(usize::try_from(len).unwrap_or(0));
                file.read_to_end(&mut b)
            })
            .map_err(|e| format!("cannot read the file given to --data: {e}"))?;
    }
    Ok(Some(b))
}

/// Whether `body` holds a private key's PEM armour anywhere, on a line of its own or inside a
/// JSON string: `-----BEGIN `, a label that ends in `PRIVATE KEY` (PKCS#8, RSA, EC, OPENSSH,
/// ENCRYPTED, ...), then `-----` (Q386 a, #257). A certificate's armour is not one.
fn holds_private_key(body: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN ";
    (0..body.len())
        .filter(|&i| body[i..].starts_with(BEGIN))
        .any(|i| {
            let label = &body[i + BEGIN.len()..];
            label
                .windows(5)
                .position(|w| w == b"-----")
                .is_some_and(|end| label[..end].ends_with(b"PRIVATE KEY"))
        })
}

/// Said when the body given to `torngat api --data` holds a private key; it shows none of it.
const PRIVATE_KEY_REFUSED: &str = "the body given to --data holds a private key (PEM armour): it \
     is not shown, and nothing was sent. A request never carries a private key";

async fn run(cli: &Cli, body: Option<zeroize::Zeroizing<Vec<u8>>>) -> Result<(), String> {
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
        Command::Trust {
            ca_fingerprint,
            out,
            force,
        } => {
            let out = match out {
                Some(p) => FileArg::given(p.clone(), "--out"),
                None => FileArg::default(config_file("ca.pem")?),
            };
            return trust(&cli.api, ca_fingerprint, &out, *force).await;
        }
        _ => {}
    }
    let client = Client::new(&cli.api, &key_file(cli)?, &ca_file(cli))?;
    let c = &client;
    let project = cli.project.as_deref();
    match &cli.command {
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
        Command::Member(MemberCmd::Forget {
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
        Command::Node(NodeCmd::WithdrawForce { node }) => withdraw_force(c, cli, node).await,
        Command::Member(MemberCmd::List { removed: false }) => {
            let v = parse(&c.request("GET", "/v1/platform/members", None).await?)?;
            if cli.output == Some(Format::Json) {
                print_json(&v);
                return Ok(());
            }
            let items = v["members"].as_array().cloned().unwrap_or_default();
            print(&output::render(&output::MEMBERS, &items));
            for note in output::member_notes(&v) {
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
            let path = NODE.item_path(project, name)?;
            let roles: std::collections::BTreeSet<_> = roles.0.iter().collect();
            let out = patch_spec_answer(c, &path, |spec| {
                spec["roles"] = json!(roles);
                if let Some(a) = peer_address {
                    spec["peer_address"] = json!(a);
                }
            })
            .await?;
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
            crud(c, &NODE_REGISTRATION, cli, &Crud::List).await
        }
        Command::Node(NodeCmd::Unregister { name }) => {
            let path = NODE_REGISTRATION.item_path(None, name)?;
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
        Command::Node(NodeCmd::SetLabels { name, labels }) => {
            let labels = labels_arg(labels)?;
            set_labels(c, &NODE.item_path(None, name)?, &labels).await
        }
        Command::Node(NodeCmd::SetHostVersion { name, version }) => {
            let path = NODE.item_path(project, name)?;
            // The API clears the target on an explicit empty string, never on a missing key; an
            // empty argument is not that request.
            if version.is_empty() {
                return Err("the version is empty: give a release version, or `none`".into());
            }
            let version = if version == "none" { "" } else { version };
            patch_spec(c, &path, |spec| spec["host_version"] = json!(version)).await
        }
        Command::Node(NodeCmd::Ineligible { name, role }) => {
            let path = NODE.item_path(None, name)?;
            role_notes(
                &patch_spec_answer(c, &path, |spec| set_placement(spec, *role, false)).await?,
            );
            Ok(())
        }
        Command::Node(NodeCmd::Eligible { name, role }) => {
            let path = NODE.item_path(None, name)?;
            role_notes(
                &patch_spec_answer(c, &path, |spec| set_placement(spec, *role, true)).await?,
            );
            Ok(())
        }
        Command::Level(cmd) => level(c, cmd).await,
        Command::Streams(cmd) => streams(c, cmd).await,
        Command::NewNodes(cmd) => new_nodes(c, cmd).await,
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
        Command::Volume(VolumeCmd::Crud(k)) => crud(c, &VOLUME, cli, k).await,
        Command::Volume(VolumeCmd::Create {
            name,
            volume_type,
            size_gib,
        }) => create(c, &VOLUME, cli, name, volume_body(volume_type, *size_gib)).await,
        Command::Volume(VolumeCmd::Resize { name, size_gib }) => {
            let path = VOLUME.item_path(project, name)?;
            patch_spec(c, &path, |spec| spec["size_gib"] = json!(size_gib)).await
        }
        Command::Instance(InstanceCmd::Crud(Crud::Delete(a))) => {
            let path = INSTANCE.item_path(project, &a.name)?;
            let op = parse(&c.request("DELETE", &path, None).await?)?;
            if cli.output == Some(Format::Json) {
                print_json(&op);
            } else {
                print(&format!("{}\n", instance_delete_text(&a.name, &op)));
            }
            Ok(())
        }
        Command::Instance(InstanceCmd::Crud(k)) => crud(c, &INSTANCE, cli, k).await,
        Command::Instance(InstanceCmd::Create(a)) => {
            let mut keys = Vec::new();
            for f in &a.ssh_key_files {
                let text = std::fs::read_to_string(f)
                    .map_err(|e| format!("cannot read the file given to --ssh-key-file: {e}"))?;
                keys.extend(parse_ssh_keys(&text));
            }
            create(c, &INSTANCE, cli, &a.name, instance_body(a, keys)?).await
        }
        Command::Instance(InstanceCmd::Start(a)) => power(c, cli, &a.name, "running").await,
        Command::Instance(InstanceCmd::Stop(a)) => power(c, cli, &a.name, "stopped").await,
        Command::Instance(InstanceCmd::Console { name, bytes }) => {
            let mut path = format!("{}/consoleOutput", INSTANCE.item_path(project, name)?);
            if let Some(b) = bytes {
                let _ = write!(path, "?bytes={b}");
            }
            print(&output::sanitize(&c.request("GET", &path, None).await?));
            Ok(())
        }
        Command::Image(ImageArgs { platform, cmd }) => {
            let kind = if *platform { &PLATFORM_IMAGE } else { &IMAGE };
            match cmd {
                ImageCmd::Crud(k) => crud(c, kind, cli, k).await,
                ImageCmd::Import(a) => create(c, kind, cli, &a.name, image_body(a)?).await,
            }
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
        Command::Version
        | Command::Trust { .. }
        | Command::AdminKey(
            AdminKeyCmd::New { .. } | AdminKeyCmd::Fingerprint | AdminKeyCmd::Replace { .. },
        ) => Ok(()),
        Command::Api { method, path, .. } => {
            if !path.starts_with('/') {
                return Err("the path must start with /".into());
            }
            let body = body.map(|mut b| std::mem::take(&mut *b));
            let out = c.request(method, path, body).await?;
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

/// The removals of roles from nodes (`GET /v1/platform/roleRemovals`), those that are not over or
/// with `ended` those that ended. A server of a release without the list answers `404`: said so.
async fn removals(c: &Client, ended: bool) -> Result<Vec<Value>, String> {
    let path = if ended {
        "/v1/platform/roleRemovals?state=ended"
    } else {
        "/v1/platform/roleRemovals"
    };
    let body = c.request("GET", path, None).await.map_err(|e| {
        if e.status == 404 {
            "the controller runs a release without this command: update the controllers first"
                .to_string()
        } else {
            e.into()
        }
    })?;
    let v = parse(&body)?;
    Ok(v["removals"].as_array().cloned().unwrap_or_default())
}

/// `torngat node removals` and `torngat member list --removed`: the removals (of `node` if given,
/// those `keep` keeps), as a table with a line for each that has more to say, or as JSON.
async fn show_removals(
    c: &Client,
    cli: &Cli,
    node: Option<&Name>,
    ended: bool,
    keep: impl Fn(&Value) -> bool,
) -> Result<(), String> {
    let items: Vec<Value> = removals(c, ended)
        .await?
        .into_iter()
        .filter(|r| node.is_none_or(|n| r["node"] == n.as_str()) && keep(r))
        .collect();
    if cli.output == Some(Format::Json) {
        print_json(&json!({ "removals": items }));
        return Ok(());
    }
    let cols = if ended {
        &output::ENDED_REMOVALS
    } else {
        &output::REMOVALS
    };
    print(&output::render(cols, &items));
    for line in items.iter().filter_map(output::removal_line) {
        eprintln!("{line}");
    }
    Ok(())
}

/// The typed confirmation of an act that cannot be taken back (`force-remove`, `forget`): the
/// node's name, given with `--confirm` (`given`), or typed at a prompt written to `out` and read
/// from `input` when that is a terminal (`tty`). Refused otherwise. `--confirm` takes only a name
/// (key text pasted there by mistake is refused by the parser, unprinted), and a wrong one is not
/// repeated.
fn confirm_name(
    node: &Name,
    given: Option<&Name>,
    tty: bool,
    input: &mut dyn std::io::BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let refused = |why: &str| Err(format!("not confirmed ({why}): nothing was done"));
    if let Some(g) = given {
        return if g == node {
            Ok(())
        } else {
            refused(&format!("--confirm does not name node {node}"))
        };
    }
    if !tty {
        return refused(&format!(
            "standard input is not a terminal: give --confirm {node} to confirm without one"
        ));
    }
    write!(out, "Type the node's name ({node}) to go on: ")
        .and_then(|()| out.flush())
        .map_err(|e| format!("cannot ask for the confirmation: {e}"))?;
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the confirmation: {e}"))?;
    if line.trim_end_matches(['\n', '\r']) == node.as_str() {
        Ok(())
    } else {
        refused("the name typed is not the node's")
    }
}

/// `torngat node force-remove <node> <role>` (`role` given) and `torngat member forget <node>`:
/// reads the removals that wait for the node (of that role), shows each with what its node reports
/// and what ending its wait does and may leave (owner's decision Q85 a), asks once for the typed
/// confirmation, then ends each, one call per member id it showed (owner's decision Q81 a), and
/// shows each answer again with what may remain. Not asked for, and named on stderr: a removal
/// whose mark cannot be read (nothing is decided from it) and one still `requested` (the
/// controller's to move on). Refused before anything is asked: nothing waits, the node holds a
/// current membership, or (force) the node does not exist. A wait that ended meanwhile is said and
/// the others go on (in `-o json`, listed as `already_ended`); after any other refusal, the
/// answers received are still shown (`-o json` too), with what is left. With `--drop-report-time`
/// each call asks the controller to clear the node's stored report time first (owner's decision
/// Q140 c).
async fn end_waits(
    c: &Client,
    cli: &Cli,
    node: &Name,
    role: Option<torngat_api::node::Role>,
    (confirm, drop_report_time): (Option<&Name>, bool),
) -> Result<(), String> {
    let what = role.map_or("a member role", |r| r.name());
    let mine: Vec<Value> = removals(c, false)
        .await?
        .into_iter()
        .filter(|r| {
            r["node"] == node.as_str()
                && r["member"].is_u64()
                && role.is_none_or(|ro| r["role"] == ro.name())
        })
        .collect();
    // A mark that cannot be read: said, never asked for.
    let (unreadable, readable): (Vec<Value>, Vec<Value>) =
        mine.into_iter().partition(|r| r.get("error").is_some());
    for r in &unreadable {
        eprintln!("{}", output::removal_line(r).unwrap_or_default());
    }
    let (waiting, requested): (Vec<Value>, Vec<Value>) = readable
        .into_iter()
        .partition(|r| r["state"] == "in_progress" || r["state"] == "failed");
    let still = |r: &Value| {
        format!(
            "member {} of node {node} is still being removed by the controller (requested): its \
             wait can be ended once it is removed (a voter whose removal waits for a majority in \
             reach: see `torngatd recover-store`)",
            output::field(r, "/member")
        )
    };
    if waiting.is_empty() {
        return Err(match (requested.first(), unreadable.first()) {
            (Some(r), _) => still(r),
            (None, Some(r)) => format!(
                "the mark of member {} of node {node} cannot be read: nothing is ended from it",
                output::field(r, "/member")
            ),
            (None, None) => format!("no removal of {what} waits on node {node}"),
        });
    }
    for r in &requested {
        eprintln!("{} (left as it is)", still(r));
    }
    if role.is_some()
        && let Err(e) = c
            .request("GET", &format!("/v1/platform/nodes/{node}"), None)
            .await
    {
        return Err(match e.status {
            404 => format!(
                "node {node} does not exist: a force needs it (`torngat member forget {node}` \
                 ends the wait of a membership whose node is gone)"
            ),
            _ => e.into(),
        });
    }
    // The server refuses while the node holds a current membership (owner's decision Q82 a): said
    // before anything is asked.
    if let Some(id) = current_member(c, node).await? {
        return Err(format!(
            "node {node} is member {id} of the store now: the wait for an earlier membership of it \
             is not ended while it holds one (it ends when that one does)"
        ));
    }
    for r in &waiting {
        eprintln!("{}", output::removal_line(r).unwrap_or_default());
        eprintln!("{}", output::end_wait_text(r));
    }
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    confirm_name(
        node,
        confirm,
        stdin.is_terminal(),
        &mut stdin.lock(),
        &mut std::io::stderr(),
    )?;
    let json = cli.output == Some(Format::Json);
    let mut answers = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = None;
    for r in &waiting {
        let id = r["member"].as_u64().unwrap_or_default();
        let (path, mut body) = match role {
            Some(ro) => (
                format!("/v1/platform/nodes/{node}:forceRemoveRole"),
                json!({"role": ro, "member": id}),
            ),
            None => (
                format!("/v1/platform/members/{node}:forget"),
                json!({ "member": id }),
            ),
        };
        // Sent only when asked: an earlier server refuses the field.
        if drop_report_time {
            body["drop_report_time"] = json!(true);
        }
        let a = match c
            .request("POST", &path, Some(body.to_string().into_bytes()))
            .await
        {
            Ok(out) => parse(&out)?,
            // Ended meanwhile (its node reported it, or another administrator): said, and the
            // others go on.
            Err(e)
                if e.status == 400
                    && e.text.starts_with(&format!(
                        "FAILED_PRECONDITION: the wait for member {id} already ended"
                    )) =>
            {
                eprintln!("member {id} ({node}): {e}");
                skipped.push(json!({
                    "node": node.as_str(),
                    "member": id,
                    "state": "already_ended",
                    "error": e.text,
                }));
                continue;
            }
            Err(e) => {
                failed = Some(format!("member {id}: {e}"));
                break;
            }
        };
        if !json {
            print(&format!(
                "member {id} ({node}): the wait ended ({}). {}\n",
                output::field(&a, "/how"),
                output::end_wait_text(&a)
            ));
        }
        answers.push(a);
    }
    // The answers received, also before a failure, and the waits found ended meanwhile.
    if json {
        print_json(&json!([&answers[..], &skipped[..]].concat()));
    }
    match failed {
        None => Ok(()),
        Some(e) if answers.is_empty() => Err(e),
        Some(e) => {
            let ended: Vec<String> = answers
                .iter()
                .map(|a| output::field(a, "/member"))
                .collect();
            Err(format!(
                "{e} (the wait for member {} ended; run this again for the rest)",
                ended.join(", ")
            ))
        }
    }
}

/// The removal of compute of `node` that is not over, from the list of removals: refused when
/// there is none, or when its record cannot be read.
async fn compute_removal(c: &Client, node: &Name) -> Result<Value, String> {
    let found = removals(c, false)
        .await?
        .into_iter()
        .find(|r| r["node"] == node.as_str() && r["role"] == "compute");
    match found {
        None => Err(format!("no removal of compute waits on node {node}")),
        Some(r) if r.get("error").is_some() => Err(output::removal_line(&r).unwrap_or_default()),
        Some(r) => Ok(r),
    }
}

/// `torngat node force-remove <node> compute [--wait W]` (#240 RR-6): shows the removal, the
/// instances the force will stop and which of them will then wait for the node, asks for the
/// typed confirmation, then asks the force with its wait (60 minutes when not given, set by the
/// server). Refused before anything is asked: no removal waits, or its force has started.
async fn force_compute(
    c: &Client,
    cli: &Cli,
    node: &Name,
    confirm: Option<&Name>,
    wait: Option<u64>,
) -> Result<(), String> {
    let r = compute_removal(c, node).await?;
    let number = r["compute"]["number"].as_u64().unwrap_or_default();
    if r.pointer("/compute/force_started").is_some() {
        return Err(format!(
            "the force of removal {number} of compute on node {node} has started: it cannot be \
             changed"
        ));
    }
    eprintln!("{}", output::removal_line(&r).unwrap_or_default());
    let holders = r
        .pointer("/compute/holders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let when = match wait {
        Some(0) => "at once".to_owned(),
        Some(s) => format!("in {s} s"),
        None => "in 60 minutes".to_owned(),
    };
    eprintln!(
        "The force starts {when}, unless the node is empty by then or the force is withdrawn. Then \
         every guest still on node {node} is asked to shut down, gets 120 s, and is stopped."
    );
    for h in &holders {
        let then = if h["disks"] == true {
            "waits for this node: its disks are kept, it starts again when the node has compute"
        } else {
            "restarts on another node"
        };
        let line = format!("  {}: stopped, then {then}", output::field(h, "/instance"));
        eprintln!("{}", output::sanitize(line.as_bytes()));
    }
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    confirm_name(
        node,
        confirm,
        stdin.is_terminal(),
        &mut stdin.lock(),
        &mut std::io::stderr(),
    )?;
    let mut body = json!({"role": "compute", "number": number});
    if let Some(w) = wait {
        body["wait_seconds"] = json!(w);
    }
    let out = c
        .request(
            "POST",
            &format!("/v1/platform/nodes/{node}:forceRemoveRole"),
            Some(body.to_string().into_bytes()),
        )
        .await?;
    let a = parse(&out)?;
    if cli.output == Some(Format::Json) {
        print_json(&a);
    } else {
        print(&format!(
            "removal {number} of compute ({node}): force due at {}\n",
            output::field(&a, "/compute/force_at")
        ));
    }
    Ok(())
}

/// `torngat node withdraw-force <node>` (#240 RR-6): withdraws the force of the removal of compute
/// while it waits.
async fn withdraw_force(c: &Client, cli: &Cli, node: &Name) -> Result<(), String> {
    let r = compute_removal(c, node).await?;
    let number = r["compute"]["number"].as_u64().unwrap_or_default();
    let out = c
        .request(
            "POST",
            &format!("/v1/platform/nodes/{node}:withdrawForce"),
            Some(
                json!({"role": "compute", "number": number})
                    .to_string()
                    .into_bytes(),
            ),
        )
        .await?;
    let a = parse(&out)?;
    if cli.output == Some(Format::Json) {
        print_json(&a);
    } else {
        print(&format!(
            "removal {number} of compute ({node}): force withdrawn, the removal goes on without it\n"
        ));
    }
    Ok(())
}

/// The wait of `--wait`: seconds, or a number with `s`, `m` or `h`; at most 24 hours.
fn parse_wait(s: &str) -> Result<u64, String> {
    let (digits, unit) = match s.char_indices().last() {
        Some((i, c @ ('s' | 'm' | 'h'))) => (&s[..i], c),
        _ => (s, 's'),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| "a wait such as 0, 90s, 30m or 2h".to_string())?;
    let seconds = n.checked_mul(match unit {
        'h' => 3_600,
        'm' => 60,
        _ => 1,
    });
    match seconds {
        Some(s) if s <= torngat_api::node::FORCE_WAIT_MAX_SECONDS => Ok(s),
        _ => Err("a wait of at most 24h".into()),
    }
}

/// The current member (not `removed`) of node `node`, from the member list, if any.
async fn current_member(c: &Client, node: &Name) -> Result<Option<String>, String> {
    let list = parse(&c.request("GET", "/v1/platform/members", None).await?)?;
    Ok(list["members"].as_array().and_then(|ms| {
        ms.iter()
            .find(|m| m["node"] == node.as_str() && m["state"] != "removed")
            .map(|m| output::field(m, "/id"))
    }))
}

/// Makes a renewal token for node `name` and writes it to `out`, a new file of mode 0600, made
/// before the token is (so that an existing file costs no token) and removed if there is none.
/// The token is never printed.
async fn renewal_token(
    c: &Client,
    name: &Name,
    out: &std::path::Path,
    ttl_seconds: Option<u64>,
) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    // A path the user gave is never printed: named by its option.
    let fail = |e: std::io::Error| format!("cannot write the file given to --out: {e}");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(fail)?;
    let body = match ttl_seconds {
        Some(t) => json!({ "ttl_seconds": t }),
        None => json!({}),
    };
    let path = format!("{}:renewalToken", NODE.item_path(None, name)?);
    let made = async {
        let answer = parse(
            &c.request("POST", &path, Some(body.to_string().into_bytes()))
                .await?,
        )?;
        let token = answer["token"]
            .as_str()
            .ok_or("the answer holds no token")?;
        file.write_all(format!("{token}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(fail)?;
        Ok::<_, String>(answer["expire_time"].as_str().unwrap_or("?").to_owned())
    }
    .await;
    let expire_time = made.inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })?;
    println!(
        "Renewal token for {name} written to the file given to --out (single use, expires \
         {expire_time})."
    );
    println!("Copy it to {name} for root only, then run there: torngatd renew --token-file <file>");
    Ok(())
}

/// The rows of `admin-key list`.
fn admin_keys_rows(keys: &[AdminKeyEntry]) -> Vec<Vec<String>> {
    keys.iter()
        .map(|k| {
            vec![
                k.name.to_string(),
                output::sanitize(k.fingerprint.as_bytes()),
            ]
        })
        .collect()
}

/// `trust`: the CA certificate of the chain the API at the first of `apis` that presents it
/// presents, written to `out` only if its SHA-256 is `fingerprint`. A file `out` that holds
/// something else (another cluster's CA, or what cannot be read as one certificate) is replaced
/// only with `force`; checked before the API is called, and again before the file is replaced.
async fn trust(
    apis: &[String],
    fingerprint: &str,
    out: &FileArg,
    force: bool,
) -> Result<(), String> {
    // Where the client looks first without --ca-file ([`ca_file`]).
    let default_out = config_file("ca.pem").is_ok_and(|d| d == out.path());
    let want = fingerprint
        .strip_prefix("sha256:")
        .and_then(torngat_pki::unhex::<32>)
        .map(torngat_pki::CaHash)
        .ok_or(
            "--ca-fingerprint: expected sha256:<64 lowercase hex>, the CA line of torngatd init",
        )?;
    let check = || -> Result<(), String> {
        let Ok(held) = std::fs::read(out.path()) else {
            return Ok(());
        };
        let certs = torngat_pki::pem_certs(&held).unwrap_or_default();
        match certs.as_slice() {
            [one] if want.matches(one) => Ok(()),
            _ if force => Ok(()),
            [one] => Err(format!(
                "{out} holds another CA certificate ({}): give --force to replace it (a cluster \
                 made again has another CA), or --out for another file",
                torngat_pki::CaHash::of(one)
            )),
            _ => Err(format!(
                "{out} exists and is not one CA certificate: give --force to replace it, or --out \
                 for another file"
            )),
        }
    };
    check()?;
    let mut failed = Vec::new();
    let mut found = None;
    for api in apis {
        match http::fetch_ca(api, &want).await {
            Ok(ca) => {
                found = Some(ca);
                break;
            }
            Err(e) => failed.push(e),
        }
    }
    let ca = found.ok_or_else(|| failed.join("; "))?;
    check()?;
    let pem = torngat_pki::cert_pem(&ca);
    let tmp = out.with_path(out.path().with_extension("pem.new"));
    let _ = std::fs::remove_file(tmp.path());
    write_new_private(&tmp, pem.as_bytes())?;
    std::fs::rename(tmp.path(), out.path()).map_err(|e| {
        let _ = std::fs::remove_file(tmp.path());
        format!("cannot write {out}: {e}")
    })?;
    if default_out {
        println!(
            "The cluster CA ({want}) is in {out}: the client uses it by default, no option needed."
        );
    } else {
        println!("The cluster CA ({want}) is in {out}: give it with --ca-file or TORNGAT_CA_FILE.");
    }
    Ok(())
}

async fn power(c: &Client, cli: &Cli, name: &Name, state: &'static str) -> Result<(), String> {
    let path = INSTANCE.item_path(cli.project.as_deref(), name)?;
    patch_spec(c, &path, |spec| spec["power_state"] = json!(state)).await
}

/// Whether `s` is clearly key text pasted by mistake, not a path or a label: a control or hidden
/// character (the line ends of a PEM block), `-----` (its armour), whitespace at either end, or
/// more than 1024 bytes. Anything else may be a real path and is taken: a path the user gave is
/// never printed anyway ([`FileArg`]), so a single line of a key given as one is not shown either.
fn is_key_text(s: &str) -> bool {
    const MAX_LEN: usize = 1024;
    s.len() > MAX_LEN
        || s.contains("-----")
        || s.trim() != s
        || s.chars().any(torngat_api::is_hidden)
}

/// The parser of every path argument (and of its environment variable): clear key text
/// ([`is_key_text`]) is refused with a fixed message, never shown.
fn path_arg() -> impl clap::builder::TypedValueParser<Value = PathBuf> {
    use clap::builder::TypedValueParser as _;
    clap::builder::OsStringValueParser::new().try_map(|s| {
        if is_key_text(&s.to_string_lossy()) {
            Err("this looks like key text, not a file path")
        } else {
            Ok(PathBuf::from(s))
        }
    })
}

/// Longest label: the upper bound of an X.520 common name (`ub-common-name`, RFC 5280 appendix A),
/// which is where it is written.
const MAX_LABEL_LEN: usize = 64;

/// `admin-key new --label`: written in the certificate, which is presented to the API in every
/// connection; clear key text ([`is_key_text`]) and a longer label are refused unseen.
fn label_arg(s: &str) -> Result<String, &'static str> {
    if is_key_text(s) || s.chars().count() > MAX_LABEL_LEN {
        Err("a label of at most 64 characters, not key text")
    } else {
        Ok(s.to_owned())
    }
}

/// Whether `s` has the shape of a flag or word of the command line (`--key-file`, `list`):
/// short and lowercase, which key text does not have.
fn is_plain_word(s: &str) -> bool {
    let w = s
        .strip_prefix("--")
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    w.len() <= 32
        && w.starts_with(|c: char| c.is_ascii_lowercase())
        && w.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The parser's error without what the user typed: clap echoes a value it refuses
/// (`invalid value '…'`), an argument it does not know (`unexpected argument '…'`) and a tip with
/// it, and that could be a key file pasted by mistake. Flag-like words stay, to say what was wrong.
fn without_input(mut e: clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if matches!(
        e.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        return e;
    }
    let hidden = || ContextValue::String("<hidden>".to_owned());
    e.remove(ContextKind::Suggested);
    // An empty one is none given: clap then says that a value is required (#257).
    if let Some(given) = e.get(ContextKind::InvalidValue)
        && !matches!(given, ContextValue::String(s) if s.is_empty())
    {
        e.insert(ContextKind::InvalidValue, hidden());
    }
    let typed = match e.kind() {
        ErrorKind::UnknownArgument => ContextKind::InvalidArg,
        ErrorKind::InvalidSubcommand => ContextKind::InvalidSubcommand,
        _ => return e,
    };
    if !matches!(e.get(typed), Some(ContextValue::String(s)) if is_plain_word(s)) {
        e.insert(typed, hidden());
    }
    e
}

/// Said when an argument or a variable holds PEM armour ([`armoured`]); it names none of them.
const ARMOUR_REFUSED: &str = "an argument or a TORNGAT_ variable holds PEM armour (five dashes): \
     it is key text, not shown, and nothing was done. Give a key file by its path (--key-file)";

/// The environment variables the parser reads (`TORNGAT_*`), from its own definitions.
fn env_vars(cmd: &clap::Command) -> Vec<std::ffi::OsString> {
    cmd.get_arguments()
        .filter_map(|a| a.get_env().map(std::ffi::OsStr::to_owned))
        .chain(cmd.get_subcommands().flat_map(env_vars))
        .collect()
}

/// Whether any argument in `args`, or any variable the parser reads (as `var` gives it), holds
/// PEM armour (`-----`): a key file pasted by mistake (#257). Looked at before parsing, so that no
/// free text (a description, a source, an uplink, the method and path of `torngat api`, a
/// fingerprint, a label, an address, a project) carries it to the API or into a message.
fn armoured(
    args: &[std::ffi::OsString],
    var: impl Fn(&std::ffi::OsStr) -> Option<std::ffi::OsString>,
) -> bool {
    let holds = |v: &std::ffi::OsStr| v.to_string_lossy().contains("-----");
    args.iter().any(|a| holds(a))
        || env_vars(&<Cli as clap::CommandFactory>::command())
            .iter()
            .filter_map(|v| var(v))
            .any(|v| holds(&v))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if armoured(&args, |v| std::env::var_os(v)) {
        eprintln!("error: {ARMOUR_REFUSED}");
        return ExitCode::from(2);
    }
    let cli = Cli::try_parse().unwrap_or_else(|e| without_input(e).exit());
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
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Error text may echo what a tenant wrote.
            let text = output::sanitize(e.as_bytes()).replace(['\n', '\t'], " ");
            eprintln!("error: {text}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// #167 PR 6: after `set-roles`, `eligible` and `ineligible`, one line per role of the answer,
    /// with the node's name; nothing for an answer that is not JSON or shows no role.
    #[test]
    fn role_notes_name_the_node_and_each_role() {
        let answer = serde_json::json!({
            "metadata": {"name": "n1"},
            "status": {"roles": [
                {"role": "compute",
                 "placement": {"set": "eligible", "effective": "ineligible", "from": "health",
                               "reason": "starting"},
                 "health": {"state": "starting", "message": "starting: not reported yet"}},
                {"role": "controller", "health": {"state": "ready", "message": "ready: voter"}},
            ]},
        });
        assert_eq!(
            role_note_lines(answer.to_string().as_bytes()),
            [
                "node n1: compute: ineligible (starting); starting: not reported yet",
                "node n1: controller: ready: voter",
            ]
        );
        let none = serde_json::json!({"metadata": {"name": "n1"}, "status": {}});
        assert!(role_note_lines(none.to_string().as_bytes()).is_empty());
        assert!(role_note_lines(b"not json").is_empty());
    }

    fn create_args(extra: &[&str]) -> InstanceCreate {
        let mut argv = vec![
            "torngat",
            "instance",
            "create",
            "vm-1",
            "--vcpus",
            "2",
            "--memory-mib",
            "2048",
        ];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Instance(InstanceCmd::Create(a)) => *a,
            _ => panic!("not a create"),
        }
    }

    /// `set-roles` takes every role the API knows, the non-voting controller's by its one name,
    /// and names them all when it refuses one; `--peer-address` takes an address other members
    /// can reach, at the peer port when none is given.
    #[test]
    fn roles_and_peer_addresses() {
        use torngat_api::node::Role;
        let r = parse_roles("compute,standby-controller").unwrap();
        assert_eq!(r.0, [Role::Compute, Role::StandbyController]);
        let e = parse_roles("standby").unwrap_err();
        assert!(
            e.contains("controller, compute, storage, gateway, standby-controller, or none"),
            "{e}"
        );
        assert_eq!(
            parse_peer_address("10.0.0.2").unwrap(),
            "10.0.0.2:7445".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_peer_address("[2001:db8::2]:7446").unwrap(),
            "[2001:db8::2]:7446"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
        assert_eq!(
            parse_peer_address("2001:db8::2").unwrap().port(),
            torngat_api::node::PEER_PORT
        );
        let note = member_address_note(
            br#"{"metadata":{"name":"n2"},"status":{"member":{"id":2,"address":"10.0.0.2:7445","state":"adding"}}}"#,
        )
        .unwrap();
        assert!(
            note.contains("member 2")
                && note.contains("10.0.0.2:7445")
                && note.contains("set-roles n2 <roles> --peer-address"),
            "{note}"
        );
        // A member past `adding` cannot be corrected: no hint to do it.
        assert_eq!(
            member_address_note(
                br#"{"metadata":{"name":"n2"},"status":{"member":{"id":2,"address":"10.0.0.2:7445","state":"removing"}}}"#,
            ),
            None
        );
        assert_eq!(member_address_note(br#"{"status":{}}"#), None);
        assert_eq!(member_address_note(b"not json"), None);
        for bad in [
            "",
            "host",
            "127.0.0.1",
            "0.0.0.0:7445",
            "10.0.0.2:0",
            "10.0.0.2:x",
        ] {
            assert!(parse_peer_address(bad).is_err(), "{bad}");
        }
        let argv = [
            "torngat",
            "node",
            "set-roles",
            "n2",
            "standby-controller",
            "--peer-address",
            "10.0.0.2",
        ];
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Node(NodeCmd::SetRoles { peer_address, .. }) => {
                assert_eq!(peer_address, Some("10.0.0.2:7445".parse().unwrap()));
            }
            _ => panic!("not set-roles"),
        }
    }

    #[test]
    fn names_and_projects() {
        assert!(parse_name("vm-1").is_ok());
        for bad in ["", "1a", "A", "a_b", "a/b", "a?b", "../x", "a-"] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
        assert_eq!(
            project_path(Some("acme/web")).unwrap(),
            "/v1/orgs/acme/projects/web"
        );
        assert!(project_path(Some("acme")).is_err());
        assert!(project_path(Some("acme/web/x")).is_err());
        assert!(project_path(Some("acme/web-")).is_err());
        assert!(project_path(None).is_err());
    }

    #[test]
    fn paths() {
        assert_eq!(
            POOL.item_path(None, &n("p")).unwrap(),
            "/v1/platform/storagePools/p"
        );
        assert_eq!(
            VOLUME.collection_path(Some("a/b")).unwrap(),
            "/v1/orgs/a/projects/b/volumes"
        );
        assert!(VOLUME.collection_path(None).is_err());
    }

    #[test]
    fn simple_bodies() {
        assert_eq!(
            pool_body(&n("n1"), Driver::Zfs, "tank"),
            json!({"spec": {"node": "n1", "driver": "zfs", "source": "tank"}})
        );
        assert_eq!(
            type_body(&[n("a"), n("b")], Some("d")),
            json!({"spec": {"pools": ["a", "b"], "description": "d"}})
        );
        assert_eq!(
            type_body(&[n("a")], None),
            json!({"spec": {"pools": ["a"]}})
        );
        assert_eq!(
            volume_body(&n("fast"), 10),
            json!({"spec": {"volume_type": "fast", "size_gib": 10}})
        );
    }

    #[test]
    fn instance_bodies() {
        let body = instance_body(&create_args(&[]), vec![]).unwrap();
        assert_eq!(body["spec"]["vcpus"], 2);
        assert_eq!(body["spec"]["memory_mib"], 2048);
        assert_eq!(body["spec"]["power_state"], "running");
        assert!(body["spec"].get("boot_disk").is_none());

        let a = create_args(&[
            "--boot-type",
            "fast",
            "--boot-size-gib",
            "20",
            "--image",
            "debian",
            "--platform-image",
            "--disk",
            "data-1",
            "--disk",
            "data-2",
            "--stopped",
        ]);
        let spec = &instance_body(&a, vec![]).unwrap()["spec"];
        assert_eq!(spec["power_state"], "stopped");
        assert_eq!(
            spec["boot_disk"],
            json!({"volume_type": "fast", "size_gib": 20, "keep": false,
                "image": {"name": "debian", "platform": true}})
        );
        assert_eq!(
            spec["disks"],
            json!([{"volume": "data-1"}, {"volume": "data-2"}])
        );
    }

    #[test]
    fn instance_delete_says_what_happened() {
        let id = "0192f0a0-0000-7000-8000-000000000001";
        let done = json!({"id": id, "target": "t", "done": true});
        assert_eq!(
            instance_delete_text(&n("vm-1"), &done),
            format!("instance vm-1 removed at once (operation {id}, done)")
        );
        let waiting = json!({"id": id, "target": "t", "done": false,
            "message": "waiting for the instance's node to stop it"});
        assert_eq!(
            instance_delete_text(&n("vm-1"), &waiting),
            format!(
                "instance vm-1 is being deleted (operation {id}: waiting for the instance's \
                 node to stop it); follow it with: torngat api GET /v1/operations/{id}"
            )
        );
        // An operation that is done with an error is not "removed".
        let failed = json!({"id": id, "target": "t", "done": true,
            "error": {"code": "CANCELLED", "message": "x"}});
        assert!(instance_delete_text(&n("vm-1"), &failed).contains("being deleted"));
    }

    #[test]
    fn instance_specs_are_validated() {
        let mut a = create_args(&[]);
        a.vcpus = 0;
        assert!(instance_body(&a, vec![]).unwrap_err().contains("vcpus"));
        let a = create_args(&["--disk", "d", "--disk", "d"]);
        assert!(instance_body(&a, vec![]).is_err());
        assert!(instance_body(&create_args(&[]), vec!["not a key".into()]).is_err());
    }

    #[test]
    fn boot_options_go_together() {
        let try_parse = |extra: &[&str]| {
            let mut argv = vec![
                "torngat",
                "instance",
                "create",
                "v",
                "--vcpus",
                "1",
                "--memory-mib",
                "64",
            ];
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv).is_ok()
        };
        assert!(!try_parse(&["--boot-type", "fast"]));
        assert!(!try_parse(&["--image", "debian"]));
        assert!(!try_parse(&["--platform-image"]));
        assert!(try_parse(&["--boot-type", "fast", "--boot-size-gib", "5"]));
    }

    #[test]
    fn ssh_key_files() {
        assert_eq!(
            parse_ssh_keys("# mine\nssh-ed25519 AAAA a\n\n  ssh-rsa BBBB b  \n"),
            ["ssh-ed25519 AAAA a", "ssh-rsa BBBB b"]
        );
    }

    #[test]
    fn updates_keep_the_whole_spec() {
        let obj = json!({"metadata": {"etag": "7"},
            "spec": {"vcpus": 2, "memory_mib": 64, "power_state": "running", "future": [1]}, "status": {}});
        assert_eq!(
            update_body(&obj, |s| s["power_state"] = json!("stopped")).unwrap(),
            json!({"etag": "7", "spec": {"vcpus": 2, "memory_mib": 64,
                "power_state": "stopped", "future": [1]}})
        );
        assert!(update_body(&json!({"spec": {}}), |_| {}).is_err());
    }

    /// A key file given where a fingerprint goes (a mistake) is taken as the value, not echoed by
    /// the parser, and the fingerprint check names no part of it.
    #[test]
    fn a_key_given_as_a_fingerprint_is_never_echoed() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        for text in [file.as_str(), "-----BEGIN PRIVATE KEY-----"] {
            let given = match parsed(&["admin-key", "add", "laptop", text]) {
                Command::AdminKey(AdminKeyCmd::Add { fingerprint, .. }) => fingerprint,
                c => panic!("{c:?}"),
            };
            let removed = match parsed(&["admin-key", "remove", "laptop", "--fingerprint", text]) {
                Command::AdminKey(AdminKeyCmd::Remove { fingerprint, .. }) => fingerprint.unwrap(),
                c => panic!("{c:?}"),
            };
            for f in [given, removed] {
                let e = torngat_pki::admin::AdminFingerprint::parse(&f).unwrap_err();
                assert!(!e.contains("PRIVATE") && !e.contains("BEGIN"), "{e}");
            }
        }
        // Every other argument that could receive key text. Clear key text (a block, its armour,
        // a padded line) is refused by the parser everywhere but a fingerprint, which takes it and
        // refuses it without naming it (above). A bare line (or a hex or base64url value) may be
        // a path, and is taken there: a path the user gave is never printed (`FileArg`, and
        // `pasted_key_text_is_never_printed` in tests/cli.rs). Wherever the parser refuses, its
        // error as `main` prints it holds none of the text (the value, the argument, the tip).
        let cert_line = file.lines().nth(1).unwrap().to_owned();
        let body = file
            .lines()
            .skip_while(|l| !l.contains("PRIVATE KEY"))
            .nth(1)
            .unwrap()
            .to_owned();
        let padded = format!(" {body} ");
        let clear = [
            file.as_str(),
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGINSECRETKEY",
            padded.as_str(),
        ];
        let lines = [
            cert_line.as_str(),
            body.as_str(),
            RSA_LAST_LINE,
            OPENSSH_LAST_LINE,
            HEX_64,
            BASE64URL,
        ];
        // What the parser does there: `Taken` as the value, `Refused`, or `Refused` by the
        // value's own check (`ValueValidation`); for clear key text, then for a bare line.
        #[derive(Debug, Clone, Copy)]
        enum Want {
            Taken,
            Refused,
            Invalid,
        }
        use Want::{Invalid, Refused, Taken};
        use clap::error::ErrorKind::{InvalidValue, ValueValidation};
        let positions: [(&[&str], Want, Want); 22] = [
            (&["trust", "--ca-fingerprint", "@"], Taken, Taken),
            (&["trust", "--ca-fingerprint=@"], Taken, Taken),
            (&["admin-key", "add", "x", "@"], Taken, Taken),
            (
                &["admin-key", "remove", "x", "--fingerprint", "@"],
                Taken,
                Taken,
            ),
            (
                &["trust", "--ca-fingerprint", "x", "--out", "@"],
                Refused,
                Taken,
            ),
            (
                &["trust", "--ca-fingerprint", "x", "--out=@"],
                Invalid,
                Taken,
            ),
            (&["admin-key", "add", "@", "x"], Refused, Refused),
            (&["admin-key", "remove", "@"], Refused, Refused),
            (
                &["admin-key", "replace", "--name", "@", "--new-key-file", "x"],
                Refused,
                Refused,
            ),
            (
                &["admin-key", "replace", "--name", "x", "--new-key-file", "@"],
                Refused,
                Taken,
            ),
            (
                &["admin-key", "replace", "--name", "x", "--new-key-file=@"],
                Invalid,
                Taken,
            ),
            (&["--key-file", "@", "node", "list"], Refused, Taken),
            (&["--key-file=@", "node", "list"], Invalid, Taken),
            (&["--ca-file=@", "node", "list"], Invalid, Taken),
            (&["admin-key", "add", "x", "y", "@"], Refused, Refused),
            (&["node", "set-roles", "n", "@"], Refused, Refused),
            (
                &["node", "set-roles", "n", "compute", "--peer-address", "@"],
                Refused,
                Refused,
            ),
            (
                &["node", "set-roles", "n", "compute", "--peer-address=@"],
                Invalid,
                Invalid,
            ),
            (&["network", "create", "n", "--cidr=@"], Invalid, Invalid),
            (&["boot", "add-signer", "db", "--cert=@"], Invalid, Taken),
            (&["api", "GET", "/v1/x", "--data=@"], Invalid, Taken),
            (&["admin-key", "new", "--label=@"], Invalid, Taken),
        ];
        let never_shown: Vec<&str> = clear
            .iter()
            .chain(&lines)
            .map(|t| t.trim())
            .chain(["BEGIN", "PRIVATE", "SECRET"])
            .collect();
        for (texts, is_clear) in [(&clear[..], true), (&lines[..], false)] {
            for &text in texts {
                for (pos, want_clear, want_line) in positions {
                    let want = if is_clear { want_clear } else { want_line };
                    let argv: Vec<String> = ["torngat"]
                        .into_iter()
                        .chain(pos.iter().copied())
                        .map(|a| a.replace('@', text))
                        .collect();
                    let e = match (Cli::try_parse_from(&argv), want) {
                        (Ok(_), Taken) => continue,
                        (Err(e), Refused) => e,
                        (Err(e), Invalid) if e.kind() == ValueValidation => e,
                        (r, _) => panic!(
                            "{pos:?} with {text:?}: {want:?} expected, got {:?}",
                            r.err()
                        ),
                    };
                    let shown = without_input(e).render().to_string();
                    for part in &never_shown {
                        assert!(!shown.contains(part), "{pos:?} printed {part}: {shown}");
                    }
                }
            }
        }
        // Every option of the CLI, given a padded line (clear key text), then a bare line: refused
        // by the parser, which prints none of it, or taken by exactly the options listed.
        let mut all = Vec::new();
        options_of(&<Cli as clap::CommandFactory>::command(), &[], &mut all);
        assert!(all.len() > 30, "{all:?}");
        for (text, takers) in [
            (padded.as_str(), FREE_TEXT.to_vec()),
            (body.as_str(), [FREE_TEXT, PATHS, &["label"]].concat()),
        ] {
            let mut taken = std::collections::BTreeSet::new();
            for (subcommands, long) in &all {
                let argv: Vec<String> = ["torngat".to_owned()]
                    .into_iter()
                    .chain(subcommands.iter().cloned())
                    .chain([format!("--{long}={text}")])
                    .collect();
                // Refused by the value's check, or taken (an error then is about something else,
                // such as a missing argument).
                match Cli::try_parse_from(&argv) {
                    Err(e) if matches!(e.kind(), ValueValidation | InvalidValue) => {
                        let shown = without_input(e).render().to_string();
                        assert!(!shown.contains(&body), "{argv:?}: {shown}");
                    }
                    _ => {
                        taken.insert(long.as_str());
                    }
                }
            }
            // Exactly those: a new option that takes key text is noticed here.
            let want: std::collections::BTreeSet<&str> = takers.into_iter().collect();
            assert_eq!(taken, want, "{text:?}");
        }
        // What was wrong is still said for an ordinary mistake.
        let e = Cli::try_parse_from(["torngat", "--nope"]).unwrap_err();
        assert!(without_input(e).render().to_string().contains("--nope"));
    }

    /// #257: an option given no value says so; only a value given is hidden.
    #[test]
    fn a_missing_value_is_said_and_only_a_value_given_is_hidden() {
        for argv in [
            &["torngat", "node", "renewal-token", "n1", "--out"][..],
            &["torngat", "node", "list", "--key-file"],
            &["torngat", "node", "list", "--output"],
        ] {
            let e = Cli::try_parse_from(argv).unwrap_err();
            let shown = without_input(e).render().to_string();
            assert!(shown.contains("a value is required"), "{argv:?}: {shown}");
            assert!(!shown.contains("<hidden>"), "{argv:?}: {shown}");
        }
        let e =
            Cli::try_parse_from(["torngat", "node", "list", "--output", "x9f86d081"]).unwrap_err();
        let shown = without_input(e).render().to_string();
        assert!(shown.contains("<hidden>"), "{shown}");
        assert!(!shown.contains("x9f86d081"), "{shown}");
    }

    /// #257: the parsed command line and a file given to an option show no path in `Debug`: what
    /// was given there could be key text pasted by mistake.
    #[test]
    fn debug_shows_no_path_or_free_text() {
        let secret = "x9f86d081884c7d659a2feaa0c55ad015";
        let file = FileArg::given(PathBuf::from(secret), "--key-file");
        assert!(!format!("{file:?}").contains(secret), "{file:?}");
        assert!(!format!("{:?}", FileArg::default(PathBuf::from(secret))).contains(secret));
        let cli = Cli::try_parse_from([
            "torngat",
            &format!("--api=https://{secret}:8443"),
            &format!("--ca-file={secret}"),
            &format!("--key-file={secret}"),
            &format!("--project={secret}/p"),
            "api",
            "POST",
            &format!("/v1/{secret}"),
            &format!("--data={secret}"),
        ])
        .unwrap();
        for shown in [format!("{cli:?}"), format!("{cli:#?}")] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    /// #257: a key file, its armour included, is refused before parsing wherever it is given:
    /// every option of the CLI (`FREE_TEXT` above among them), an argument, or a variable the
    /// parser reads; with a message that holds none of it. Text without armour goes on to the
    /// parser.
    #[test]
    fn key_armour_is_refused_before_parsing() {
        use std::ffi::{OsStr, OsString};
        let file = torngat_pki::admin::new_admin_key("t")
            .unwrap()
            .0
            .to_string();
        let none = |_: &OsStr| None::<OsString>;
        let argv = |a: &[String]| a.iter().map(OsString::from).collect::<Vec<_>>();
        let mut all = Vec::new();
        options_of(&<Cli as clap::CommandFactory>::command(), &[], &mut all);
        for long in FREE_TEXT {
            assert!(all.iter().any(|(_, l)| l == long), "{long}");
        }
        for (subcommands, long) in &all {
            let mut a = subcommands.clone();
            a.push(format!("--{long}={file}"));
            assert!(armoured(&argv(&a), none), "{a:?}");
            // An argument where a value or a positional goes.
            a.pop();
            a.push(file.clone());
            assert!(armoured(&argv(&a), none), "{a:?}");
        }
        // The variables: those the parser reads, each one.
        let mut vars = env_vars(&<Cli as clap::CommandFactory>::command());
        vars.sort();
        vars.dedup();
        assert_eq!(
            vars,
            [
                "TORNGAT_API",
                "TORNGAT_CA_FILE",
                "TORNGAT_KEY_FILE",
                "TORNGAT_PROJECT"
            ]
        );
        let args = argv(&["node".into(), "list".into()]);
        for name in &vars {
            let set = |v: &OsStr| (v == name).then(|| OsString::from(&file));
            assert!(armoured(&args, set), "{name:?}");
        }
        // Another variable is not read; text without the armour goes on.
        assert!(!armoured(&args, |v: &OsStr| {
            (v == "TORNGAT_OTHER").then(|| OsString::from(&file))
        }));
        let plain = argv(&[
            "volume-type".into(),
            "create".into(),
            "t".into(),
            "--pool".into(),
            "p".into(),
            "--description".into(),
            "fast -- tier 1 ---- ssd".into(),
        ]);
        assert!(!armoured(&plain, none));
        assert!(!armoured(&[], |_: &OsStr| Some(OsString::from("----"))));
        for part in ["BEGIN", "PRIVATE", "-----"] {
            assert!(!ARMOUR_REFUSED.contains(part), "{part}");
        }
    }

    /// Q386 a: a body holds a private key when it has a private key's armour, raw or in a JSON
    /// string; a certificate, the words alone or an armour that is not closed are not one.
    #[test]
    fn a_private_key_is_found_in_a_body() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        let block = |l: &str| format!("-----BEGIN {l}-----\nMIIB\n-----END {l}-----\n");
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            for body in [
                block(label),
                json!({"spec": {"user_data": block(label)}}).to_string(),
                format!("x{}", block(label).replace('\n', "\r\n")),
            ] {
                assert!(holds_private_key(body.as_bytes()), "{body:?}");
            }
        }
        assert!(holds_private_key(file.as_bytes()));
        let cert_only = &file[..file.find("-----BEGIN PRIVATE KEY").unwrap()];
        for body in [
            cert_only.to_owned(),
            json!({"cert": cert_only}).to_string(),
            block("PUBLIC KEY"),
            "a PRIVATE KEY, said in words".to_owned(),
            "-----BEGIN PRIVATE KEY".to_owned(),
            "-----BEGIN ".to_owned(),
            String::new(),
        ] {
            assert!(!holds_private_key(body.as_bytes()), "{body:?}");
        }
        for part in ["BEGIN", "-----", "PRIVATE KEY-"] {
            assert!(!PRIVATE_KEY_REFUSED.contains(part), "{part}");
        }
    }

    /// The last line of the PEM block of an RSA key, and of an OpenSSH key; a 64-hex value (a
    /// raw P-256 scalar); a base64url one (a JWK `d`). Shapes, not real keys.
    const RSA_LAST_LINE: &str = "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ==";
    const OPENSSH_LAST_LINE: &str = "c2hBXWuHk9QzLm2vN4pR7tY1sF8gJ3dE6aZ0oKqIwAAAAEHJvb3QBAgMEBQ==";
    const HEX_64: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const BASE64URL: &str = "nO3fL9q-Xk2_Wb7mVd4ZtR8sYpQ1aE6hJcU0iGvKlMx";

    /// Clear key text is refused where a path or a label goes; anything else that may be a path
    /// is taken (and never printed).
    #[test]
    fn clear_key_text_is_refused_and_paths_are_taken() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        let key_line = file
            .lines()
            .skip_while(|l| !l.contains("PRIVATE KEY"))
            .nth(1)
            .unwrap();
        let long = "/".repeat(1025);
        for text in [
            file.as_str(),
            &file.replace('\n', ""),
            &file.replace('\n', " "),
            "-----BEGIN",
            "KEY-----",
            &format!(" {key_line}"),
            &format!("{key_line} "),
            &format!("{key_line}\n"),
            &format!("\t{HEX_64}"),
            "a\nb",
            "a\u{202e}b",
            &long,
        ] {
            assert!(is_key_text(text), "{text:?}");
            assert!(label_arg(text).is_err(), "{text:?}");
        }
        let long = format!("/srv/{}/admin.pem", "Data".repeat(240));
        for path in [
            "-",
            "admin.pem",
            "./ca.pem",
            "/home/johndoe/.config/torngat/admin.pem",
            "/srv/Backups/TorngatAdminKeys/CurrentProductionClusterKeyFile",
            "/home/JohnDoe/Documents/KeysForTorngatAdmin2026",
            "/mnt/USB-KEY/Torngat Admin Key (Backup).pem",
            "/var/lib/torngat/identity/ca.pem",
            key_line,
            RSA_LAST_LINE,
            OPENSSH_LAST_LINE,
            HEX_64,
            BASE64URL,
            &long,
        ] {
            assert!(!is_key_text(path), "{path:?}");
        }
        let e = Cli::try_parse_from([
            "torngat",
            "--key-file",
            &format!(" {key_line}"),
            "node",
            "list",
        ])
        .unwrap_err();
        let shown = without_input(e).render().to_string();
        assert!(
            shown.contains("this looks like key text, not a file path"),
            "{shown}"
        );
        assert!(!shown.contains(key_line), "{shown}");
        // A label: at most 64 characters (an X.520 common name).
        assert!(label_arg(&"a".repeat(64)).is_ok());
        assert!(label_arg(&"a".repeat(65)).is_err());
        assert!(label_arg("torngat administrator").is_ok());
    }

    /// The options whose value is free text the parser takes as it is (#257): each is checked
    /// later with a message that names no part of it (`--api`, whose address a message shows only
    /// when it has the shape of one: `Api::is_shown`; `--project`, the fingerprints,
    /// `--sha256`, `--sha512`, `--url`), or sent to the API, whose checks name none either
    /// (`--description`, `--source`, `--uplink`). A value the API takes and keeps is printed in its
    /// answer, like any stored value. PEM armour in any of them is refused before parsing
    /// (`armoured`, `key_armour_is_refused_before_parsing`).
    const FREE_TEXT: &[&str] = &[
        "api",
        "project",
        "ca-fingerprint",
        "fingerprint",
        "sha256",
        "sha512",
        "url",
        "description",
        "source",
        "uplink",
    ];

    /// The path options: they refuse clear key text and take anything else, which no message
    /// prints (`FileArg`: a path the user gave is named by its option).
    const PATHS: &[&str] = &[
        "ca-file",
        "key-file",
        "out",
        "data",
        "new-key-file",
        "cert",
        "ssh-key-file",
    ];

    /// Every option that takes a value: the subcommands that lead to it, and its long name.
    fn options_of(
        cmd: &clap::Command,
        subcommands: &[String],
        out: &mut Vec<(Vec<String>, String)>,
    ) {
        for a in cmd.get_arguments() {
            if let Some(long) = a.get_long()
                && a.get_action().takes_values()
            {
                out.extend([(subcommands.to_vec(), long.to_owned())]);
            }
        }
        for sub in cmd.get_subcommands() {
            let path = [subcommands, &[sub.get_name().to_owned()]].concat();
            options_of(sub, &path, out);
        }
    }

    fn parsed(argv: &[&str]) -> Command {
        let mut v = vec!["torngat"];
        v.extend_from_slice(argv);
        Cli::try_parse_from(v).unwrap().command
    }

    fn net_create(argv: &[&str]) -> (NetKind, Box<NetworkCreate>) {
        let mut v = vec!["network"];
        v.extend_from_slice(argv);
        match parsed(&v) {
            Command::Network(NetworkArgs {
                kind,
                cmd: NetworkCmd::Create(a),
            }) => (kind, a),
            _ => panic!("not a network create"),
        }
    }

    fn net_body(argv: &[&str]) -> Result<Value, String> {
        let (kind, a) = net_create(argv);
        a.body(kind)
    }

    #[test]
    fn image_commands() {
        let hex = "ab".repeat(32);
        let import = |extra: &[&str]| {
            let mut v = vec![
                "torngat",
                "image",
                "import",
                "debian",
                "--url",
                "https://cloud.example/d.qcow2",
                "--type",
                "fast",
            ];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        // A checksum is required, and only one.
        assert!(import(&[]).is_err());
        assert!(import(&["--sha256", &hex, "--sha512", &hex]).is_err());
        let Command::Image(ImageArgs {
            platform,
            cmd: ImageCmd::Import(a),
        }) = import(&["--sha256", &hex, "--description", "Debian 13", "--platform"])
            .unwrap()
            .command
        else {
            panic!("not an import");
        };
        assert!(platform);
        assert_eq!(
            image_body(&a).unwrap(),
            json!({"spec": {"source": {"url": "https://cloud.example/d.qcow2",
                "checksum": {"sha256": hex}}, "volume_type": "fast",
                "description": "Debian 13"}})
        );
        // The API's checks, before the request.
        let mut bad = a;
        bad.url = "http://cloud.example/d".into();
        assert!(image_body(&bad).unwrap_err().contains("https"));
        bad.url = "https://cloud.example/d".into();
        bad.sha256 = Some("ABC".into());
        assert!(image_body(&bad).unwrap_err().contains("checksum"));
        // `create` and `show` are other names for `import` and `get`.
        assert!(matches!(
            parsed(&["image", "show", "debian"]),
            Command::Image(ImageArgs {
                cmd: ImageCmd::Crud(Crud::Get(_)),
                ..
            })
        ));
        assert!(
            Cli::try_parse_from([
                "torngat",
                "image",
                "create",
                "d",
                "--url",
                "https://h/x",
                "--sha512",
                "ab",
                "--type",
                "fast"
            ])
            .is_ok()
        );
    }

    #[test]
    fn image_and_network_paths() {
        assert_eq!(
            IMAGE.item_path(Some("a/b"), &n("d")).unwrap(),
            "/v1/orgs/a/projects/b/images/d"
        );
        assert!(IMAGE.collection_path(None).is_err());
        assert_eq!(
            PLATFORM_IMAGE.collection_path(None).unwrap(),
            "/v1/platform/images"
        );
        assert_eq!(
            HOST_NETWORK.item_path(None, &n("h")).unwrap(),
            "/v1/platform/hostNetworks/h"
        );
        assert_eq!(
            PROVIDER_NETWORK.collection_path(None).unwrap(),
            "/v1/platform/providerNetworks"
        );
        assert_eq!(
            NETWORK.collection_path(Some("a/b")).unwrap(),
            "/v1/orgs/a/projects/b/networks"
        );
        assert!(NETWORK.collection_path(None).is_err());
    }

    #[test]
    fn host_network_bodies() {
        let body = net_body(&[
            "--kind",
            "host",
            "create",
            "n1-provider",
            "--node",
            "n1",
            "--uplink",
            "eno2",
            "--vlan",
            "100",
            "--role",
            "provider",
            "--role",
            "tenant",
            "--physnet",
            "physnet1",
        ])
        .unwrap();
        assert_eq!(
            body,
            json!({"spec": {"node": "n1", "uplink": "eno2", "vlan": 100, "mtu": 1500,
                "roles": ["provider", "tenant"], "physnet": "physnet1"}})
        );
        // Needed options, the API's checks, and options of other kinds.
        let with = |extra: &[&str]| {
            let mut v = vec!["--kind", "host", "create", "h"];
            v.extend_from_slice(extra);
            net_body(&v)
        };
        let err = |extra: &[&str], what: &str| {
            let e = with(extra).unwrap_err();
            assert!(e.contains(what), "{e}");
        };
        err(&["--uplink", "e", "--role", "platform"], "--node");
        err(&["--node", "n1", "--role", "platform"], "--uplink");
        err(&["--node", "n1", "--uplink", "e"], "role");
        err(
            &["--node", "n1", "--uplink", "e", "--role", "provider"],
            "physnet",
        );
        err(
            &[
                "--node",
                "n1",
                "--uplink",
                "e",
                "--role",
                "platform",
                "--cidr",
                "192.0.2.0/24",
            ],
            "--cidr does not apply to a host network",
        );
    }

    #[test]
    fn provider_network_bodies() {
        let all = [
            "--kind",
            "provider",
            "create",
            "public",
            "--physnet",
            "physnet1",
            "--vlan",
            "200",
            "--cidr",
            "203.0.113.0/24",
            "--gateway",
            "203.0.113.1",
            "--first",
            "203.0.113.10",
            "--last",
            "203.0.113.200",
            "--pool-scope",
            "external",
            "--tenants",
            "--egress",
            "--dns",
            "203.0.113.53",
        ];
        assert_eq!(
            net_body(&all).unwrap(),
            json!({"spec": {"physnet": "physnet1", "vlan": 200,
                "pool": {"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                    "first": "203.0.113.10", "last": "203.0.113.200"},
                "tenants": true, "egress": true, "dns": ["203.0.113.53"]}})
        );
        // Each required option, left out.
        for flag in [
            "--physnet",
            "--cidr",
            "--gateway",
            "--first",
            "--last",
            "--pool-scope",
        ] {
            let at = all.iter().position(|a| *a == flag).unwrap();
            let v: Vec<&str> = all[..at].iter().chain(&all[at + 2..]).copied().collect();
            assert!(net_body(&v).unwrap_err().contains(flag), "{flag}");
        }
        // The gateway must be inside the addresses.
        let mut v = all.to_vec();
        let at = v.iter().position(|a| *a == "203.0.113.1").unwrap();
        v[at] = "198.51.100.1";
        assert!(net_body(&v).is_err());
        let mut v = all.to_vec();
        v.extend(["--node", "n1"]);
        assert!(net_body(&v).unwrap_err().contains("--node does not apply"));
        // Not a CIDR (host bits): refused by the command line itself.
        assert!(
            Cli::try_parse_from([
                "torngat",
                "network",
                "create",
                "x",
                "--cidr",
                "192.0.2.1/24"
            ])
            .is_err()
        );
    }

    #[test]
    fn project_network_bodies() {
        assert_eq!(
            net_body(&["create", "lan", "--cidr", "192.0.2.0/24"]).unwrap(),
            json!({"spec": {"private": {"cidr": "192.0.2.0/24"}}})
        );
        assert_eq!(
            net_body(&["create", "wan", "--provider-network", "public"]).unwrap(),
            json!({"spec": {"provider": {"network": "public"}}})
        );
        assert!(net_body(&["create", "x"]).is_err());
        assert!(
            net_body(&[
                "create",
                "x",
                "--cidr",
                "192.0.2.0/24",
                "--provider-network",
                "p"
            ])
            .is_err()
        );
        // /30 is too small; loopback is reserved.
        assert!(net_body(&["create", "x", "--cidr", "192.0.2.0/30"]).is_err());
        assert!(net_body(&["create", "x", "--cidr", "127.0.0.0/24"]).is_err());
        let e = net_body(&["create", "x", "--cidr", "192.0.2.0/24", "--egress"]).unwrap_err();
        assert!(
            e.contains("--egress does not apply to a network of a project"),
            "{e}"
        );
    }

    #[test]
    fn level_commands() {
        assert!(matches!(
            parsed(&["level", "show"]),
            Command::Level(LevelCmd::Show)
        ));
        assert!(matches!(
            parsed(&["level", "hold"]),
            Command::Level(LevelCmd::Hold)
        ));
        assert!(matches!(
            parsed(&["level", "unhold"]),
            Command::Level(LevelCmd::Unhold)
        ));
        for bad in [&["level"][..], &["level", "set"], &["level", "hold", "now"]] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn streams_commands() {
        assert!(matches!(
            parsed(&["streams", "show"]),
            Command::Streams(StreamsCmd::Show)
        ));
        assert!(matches!(
            parsed(&["streams", "leader"]),
            Command::Streams(StreamsCmd::Leader)
        ));
        assert!(matches!(
            parsed(&["streams", "voters"]),
            Command::Streams(StreamsCmd::Voters)
        ));
        for bad in [
            &["streams"][..],
            &["streams", "all"],
            &["streams", "voters", "now"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #167: `new-nodes show` and `new-nodes set-roles <roles|none>`; an unknown role name is
    /// refused here (a member role is refused by the API).
    #[test]
    fn new_nodes_commands() {
        use torngat_api::node::Role;
        assert!(matches!(
            parsed(&["new-nodes", "show"]),
            Command::NewNodes(NewNodesCmd::Show)
        ));
        for (arg, want) in [
            ("compute", vec![Role::Compute]),
            ("compute,storage", vec![Role::Compute, Role::Storage]),
            ("none", vec![]),
        ] {
            match parsed(&["new-nodes", "set-roles", arg]) {
                Command::NewNodes(NewNodesCmd::SetRoles { roles }) => {
                    assert_eq!(roles.0, want, "{arg}")
                }
                c => panic!("{arg}: {c:?}"),
            }
        }
        for bad in [
            &["new-nodes"][..],
            &["new-nodes", "set-roles"],
            &["new-nodes", "set-roles", "worker"],
            &["new-nodes", "show", "now"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #158: `node-writes show` and `node-writes set` with at least one of `--writes-per-second`,
    /// `--burst`, `--mode count|enforce` and the `--default-...` flags that return a field to the
    /// release's default; a value and its `--default-...` together are refused. The bounds are
    /// the API's.
    #[test]
    fn node_writes_commands() {
        assert!(matches!(
            parsed(&["node-writes", "show"]),
            Command::NodeWrites(NodeWritesCmd::Show)
        ));
        for (args, want, defaults) in [
            (&["--burst", "400"][..], (None, Some(400), None), [false; 3]),
            (
                &[
                    "--writes-per-second",
                    "10",
                    "--burst",
                    "400",
                    "--mode",
                    "enforce",
                ],
                (Some(10), Some(400), Some("enforce")),
                [false; 3],
            ),
            (
                &["--mode", "count"],
                (None, None, Some("count")),
                [false; 3],
            ),
            (
                &["--default-burst"],
                (None, None, None),
                [false, true, false],
            ),
            (
                &[
                    "--mode",
                    "count",
                    "--default-writes-per-second",
                    "--default-burst",
                ],
                (None, None, Some("count")),
                [true, true, false],
            ),
            (
                &["--default-mode"],
                (None, None, None),
                [false, false, true],
            ),
        ] {
            let mut v = vec!["node-writes", "set"];
            v.extend_from_slice(args);
            match parsed(&v) {
                Command::NodeWrites(NodeWritesCmd::Set(s)) => assert_eq!(
                    (
                        (s.writes_per_second, s.burst, s.mode.as_deref()),
                        [s.default_writes_per_second, s.default_burst, s.default_mode]
                    ),
                    (want, defaults),
                    "{args:?}"
                ),
                c => panic!("{args:?}: {c:?}"),
            }
        }
        for bad in [
            &["node-writes"][..],
            &["node-writes", "set"],
            &["node-writes", "set", "--mode", "off"],
            &["node-writes", "set", "--burst", "-1"],
            &["node-writes", "set", "--burst", "many"],
            &["node-writes", "show", "now"],
            &["node-writes", "set", "--burst", "400", "--default-burst"],
            &["node-writes", "set", "--mode", "count", "--default-mode"],
            &[
                "node-writes",
                "set",
                "--writes-per-second",
                "5",
                "--default-writes-per-second",
            ],
            &["node-writes", "set", "--default-burst", "400"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #158: `node-writes set` sends back only the fields the setting stores (those the answer
    /// does not name in `defaults`) and the etag, with what was given applied: `--mode count` on a
    /// cluster that never set anything stores the mode alone, a field stored stays stored, and a
    /// `--default-...` flag leaves its field out.
    #[test]
    fn node_writes_set_sends_only_what_is_stored() {
        let set = |args: &[&str]| {
            let mut v = vec!["node-writes", "set"];
            v.extend_from_slice(args);
            match parsed(&v) {
                Command::NodeWrites(NodeWritesCmd::Set(s)) => s,
                c => panic!("{args:?}: {c:?}"),
            }
        };
        let fresh = json!({"writes_per_second": 5, "burst": 200, "mode": "enforce",
            "defaults": ["writes_per_second", "burst", "mode"], "etag": "\"0\""});
        let burst_set = json!({"writes_per_second": 5, "burst": 400, "mode": "count",
            "defaults": ["writes_per_second"], "etag": "\"9\""});
        for (answer, args, body) in [
            (
                &fresh,
                &["--mode", "count"][..],
                json!({"mode": "count", "etag": "\"0\""}),
            ),
            (&fresh, &["--default-burst"], json!({"etag": "\"0\""})),
            (
                &burst_set,
                &["--writes-per-second", "10"],
                json!({"writes_per_second": 10, "burst": 400, "mode": "count", "etag": "\"9\""}),
            ),
            (
                &burst_set,
                &["--default-burst", "--mode", "enforce"],
                json!({"mode": "enforce", "etag": "\"9\""}),
            ),
            (
                &burst_set,
                &["--default-writes-per-second"],
                json!({"burst": 400, "mode": "count", "etag": "\"9\""}),
            ),
        ] {
            let mut v = answer.clone();
            assert_eq!(node_writes_change(&mut v, &set(args)), Ok(()), "{args:?}");
            assert_eq!(v, body, "{args:?}");
        }
        for bad in [json!([1]), json!({"defaults": [1], "mode": "count"})] {
            let mut v = bad.clone();
            assert!(
                node_writes_change(&mut v, &set(&["--burst", "400"])).is_err(),
                "{bad}"
            );
        }
    }

    /// #74, #167: `node register <name> [--roles] [--label k=v ...]`, `node registrations`,
    /// `node unregister <name>`, `node set-labels <name> k=v ...|none`. A member role is refused by
    /// the API, a bad label key too; here a label without `=` and an unknown role name.
    #[test]
    fn node_registration_commands() {
        use torngat_api::node::Role;
        match parsed(&[
            "node", "register", "n5", "--roles", "compute", "--label", "rack=r12", "--label",
            "zone=",
        ]) {
            Command::Node(NodeCmd::Register {
                name,
                roles,
                labels,
            }) => {
                assert_eq!(name.as_str(), "n5");
                assert_eq!(roles.0, vec![Role::Compute]);
                assert_eq!(
                    labels,
                    [
                        ("rack".into(), "r12".into()),
                        ("zone".into(), String::new())
                    ]
                );
            }
            c => panic!("{c:?}"),
        }
        match parsed(&["node", "register", "n5"]) {
            Command::Node(NodeCmd::Register { roles, labels, .. }) => {
                assert!(roles.0.is_empty() && labels.is_empty());
            }
            c => panic!("{c:?}"),
        }
        assert!(matches!(
            parsed(&["node", "registrations"]),
            Command::Node(NodeCmd::Registrations)
        ));
        assert!(matches!(
            parsed(&["node", "unregister", "n5"]),
            Command::Node(NodeCmd::Unregister { .. })
        ));
        match parsed(&["node", "set-labels", "n5", "rack=r1", "zone=a"]) {
            Command::Node(NodeCmd::SetLabels { labels, .. }) => {
                let want = [("rack".into(), "r1".into()), ("zone".into(), "a".into())];
                assert_eq!(labels_arg(&labels), Ok(want.into()));
            }
            c => panic!("{c:?}"),
        }
        assert_eq!(labels_arg(&["none".into()]), Ok(Default::default()));
        assert!(labels_arg(&["none".into(), "a=b".into()]).is_err());
        assert!(labels_arg(&["rack".into()]).is_err());
        assert!(labels_arg(&["=v".into()]).is_err());
        assert!(labels_arg(&["a=1".into(), "a=2".into()]).is_err());
        let twice = [
            ("a".to_owned(), "1".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ];
        assert_eq!(label_map(&twice), Err("a label key is given twice".into()));
        for bad in [
            &["node", "register"][..],
            &["node", "register", "n5", "--roles", "worker"],
            &["node", "register", "n5", "--label", "rack"],
            &["node", "unregister"],
            &["node", "set-labels", "n5"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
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

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(encode("abc-1._~"), "abc-1._~");
    }

    /// The typed confirmation of force and forget: the node's name typed at the prompt on a
    /// terminal, or given with `--confirm`; anything else refuses, and without a terminal nothing
    /// is read. A wrong `--confirm` value is not repeated.
    #[test]
    fn the_confirmation_is_the_node_s_name_typed_or_given() {
        let node = n("n1");
        let confirm = |given: Option<&Name>, tty: bool, typed: &str| {
            let mut input = std::io::Cursor::new(typed.as_bytes().to_vec());
            let mut out = Vec::new();
            let r = confirm_name(&node, given, tty, &mut input, &mut out);
            (r, String::from_utf8(out).unwrap(), input.position())
        };
        let (r, prompt, _) = confirm(None, true, "n1\n");
        assert_eq!(r, Ok(()));
        assert_eq!(prompt, "Type the node's name (n1) to go on: ");
        assert_eq!(confirm(None, true, "n1\r\n").0, Ok(()));
        for typed in ["yes\n", "n2\n", " n1\n", "\n", ""] {
            let (r, _, _) = confirm(None, true, typed);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("not the node's") && e.contains("nothing was done")),
                "{typed:?}: {r:?}"
            );
        }
        // Given: no prompt, nothing read, on a terminal or not.
        for tty in [true, false] {
            let (r, prompt, read) = confirm(Some(&n("n1")), tty, "n2\n");
            assert_eq!((r, prompt.as_str(), read), (Ok(()), "", 0));
            let (r, _, read) = confirm(Some(&n("other-node")), tty, "n1\n");
            let e = r.unwrap_err();
            assert!(
                e.contains("does not name node n1") && !e.contains("other-node"),
                "{e}"
            );
            assert_eq!(read, 0);
        }
        // Without a terminal and without --confirm: refused, nothing read.
        let (r, prompt, read) = confirm(None, false, "n1\n");
        assert!(r.unwrap_err().contains("--confirm n1"));
        assert_eq!((prompt.as_str(), read), ("", 0));
    }
}
