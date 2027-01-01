//! `torngatd`: the Torngat node daemon.
//!
//! - `init`: create a new cluster on this node (CA, controller, first node, first join token),
//!   with the administrator's key fingerprint.
//! - `join`: enroll this node into an existing cluster with a join token.
//! - `renew`: get a new certificate for this node with a renewal token (the way back for a node
//!   whose certificate has expired).
//! - `run`: run whatever this node was set up as (controller node: store, API server, controller,
//!   join endpoint and agent; other nodes: agent only).
//! - `restore`: set this machine up from a backup of the controller.
//! - `member reset`: clear this node's copy of the store (a standby controller), with the daemon
//!   stopped.
//! - `new-recovery-code`: make the code that opens later backups.
//! - `set-admin-key`: replace the administrator keys by one (offline, on a controller that is the
//!   only voter).
//! - `tpm-pin`: print this machine's TPM endorsement key pin, to pre-register it on a join token.
//!
//! State directory layout. The root is 0711 (others may traverse, not list: the unprivileged QEMU
//! user must reach `instances/`); everything secret is in 0700 directories as 0600 files. The
//! controller program's part (`pki` to `member` below) is in a directory of its own, and so are the
//! serving program's (a `tls`), the operators' and the customers' program's (a `tls` and an `uploads` in
//! each):
//! ```text
//! node.json           role, node name, controller address, membership of the store (written last:
//!                     marks setup done)
//! identity/           ca.pem, node.pem (chain), and node.key or node.tpmkey (TPM-wrapped blob)
//! pki/                ca.pem, ca.key; controller.pem (chain) and controller.key of a controller
//!                     that stood down — controller only
//! keys/               platform.key, which every volume depends on — controller only
//! store/              replicated store, and its cluster uid (`cluster`) — members of the store only
//! member/             peer.pem, a non-voting member's peer certificate — those members only
//! instances/          workload runtime state
//! tls/                controller.pem (chain) and its key — the serving program's;
//!                     platform-api.pem and its key — the operators'; api.pem and its key — the
//!                     customers' program's
//! uploads/            image uploads: the platform's — the operators' program's; projects' — the
//!                     customers' program's
//! ```

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use torngat_agent::inventory::{DiskProtection, disk_protection};
use torngat_agent::storage::{Cryptsetup, Formats};
use torngat_api::Name;
use torngat_pki::{Ca, ServerRole};

mod agent_side;
mod api_program;
mod backup;
mod boot;
mod certs;
mod hidden;
mod kept;
mod known_members;
mod meeting;
mod member;
mod member_key;
mod node_key;
mod offline;
mod own_ak;
mod own_certs;
mod platform;
mod program;
mod promotion;
mod recover;
mod replaced;
mod reset;
mod schedule;
mod seam_sockets;
mod serve;
mod serve_wipe;
mod sites;
mod standby_api;
mod tenant;
mod web;
use node_key::{DEFAULT_TCTI, KeyConfig, TpmMode};

/// Default ports: control (mTLS, agents), join (server-only TLS, enrollment) and, on the network
/// (TLS), the customers' API and the operators'.
const CONTROL_PORT: u16 = 7443;
const JOIN_PORT: u16 = torngat_members::JOIN_PORT;
const API_TLS_PORT: u16 = 8443;

/// Where browsers reach the customers' API by default, on the controller that leads.
const API_BROWSERS_PORT: u16 = 8446;
/// Port of the web interface's pages.
const PAGES_PORT: u16 = 443;
const PLATFORM_TLS_PORT: u16 = torngat_members::PLATFORM_PORT;

/// `--platform-api`: the operators' loopback listener, which has no refusal limit; any other address is
/// refused.
fn parse_loopback(s: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = s
        .parse()
        .map_err(|_| format!("expected ADDRESS:PORT, not {s:?}"))?;
    if let IpAddr::V6(v6) = addr.ip()
        && let Some(v4) = v6.to_ipv4_mapped().filter(Ipv4Addr::is_loopback)
    {
        return Err(format!(
            "{addr} is an IPv4-mapped IPv6 address, which this listener does not take as loopback: write \
             {v4}:{} instead",
            addr.port()
        ));
    }
    if !addr.ip().is_loopback() {
        return Err(format!(
            "{addr} is not a loopback address: this listener has no limit on refused requests \
             (use --platform-api-tls for the network)"
        ));
    }
    Ok(addr)
}

/// Refuses a flag of the customers' listeners given to `serve`, which had them before #571: an
/// address that an operator chose must not silently stop being used. [`moved_to_platform`] does so for
/// the operators' listeners.
fn moved_to_tenant(_: &str) -> Result<std::convert::Infallible, String> {
    Err(
        "the customers' API has a program of its own: give --api-tls to `torngatd tenant`, \
         in a drop-in of torngat-controller-tenant.service, and take it out of the one of \
          torngat-controller-serve.service"
            .into(),
    )
}

fn moved_to_platform(_: &str) -> Result<std::convert::Infallible, String> {
    Err(
        "the operators' API has a program of its own: give --platform-api and --platform-api-tls \
         to `torngatd platform`, in a drop-in of torngat-controller-platform.service, and take \
         them out of the one of torngat-controller-serve.service"
            .into(),
    )
}

/// What `run` logs when the customers' API's network listener, at `api_tls`, is not where the other
/// controllers send its callers: the IP address of this controller's member record (its
/// peer address, `peer`) at port 8443 ([`torngat_members::api_address`]). `None` when it listens
/// there, on every address of that address's family, or on every IPv6 address (which takes IPv4
/// too only where the host binds dual stack, as Linux does by default: `net.ipv6.bindv6only=0`;
/// the program does not check it); and when this controller has no member record with an
/// address (nobody sends anyone here).
fn api_tls_warning(api_tls: SocketAddr, peer: Option<SocketAddr>) -> Option<String> {
    let want = torngat_members::api_address(peer?, torngat_members::API_PORT);
    off_the_leader_s_address("the customers' API", "--api-tls", api_tls, want)
}

/// [`api_tls_warning`] for the operators' network listener, when `--platform-api-tls` is given: by
/// default it is where the others send an operator, at port 8444.
fn platform_api_tls_warning(given: SocketAddr, peer: Option<SocketAddr>) -> Option<String> {
    let want = platform_address(peer?);
    off_the_leader_s_address("the operators' API", "--platform-api-tls", given, want)
}

/// The operators' API of the member whose peer listener is `peer`, on the network (Q573 a).
fn platform_address(peer: SocketAddr) -> SocketAddr {
    torngat_members::api_address(peer, PLATFORM_TLS_PORT)
}

fn off_the_leader_s_address(
    api: &str,
    flag: &str,
    listen: SocketAddr,
    want: SocketAddr,
) -> Option<String> {
    let port = want.port();
    (!covers(listen, want)).then(|| {
        format!(
            "the network listener of {api} ({flag} {listen}) is not on {want}, where the other \
             controllers send its callers when this one leads: with several controllers, \
             listen on this controller's peer address at port {port} ({flag} {want}), or \
             requests sent on to it fail"
        )
    })
}

/// Whether a listener at `listen` takes connections to `want`: the same port, and the same
/// address, every address of its family, or every IPv6 address (which takes IPv4 too, assuming a
/// dual-stack host: `net.ipv6.bindv6only=0`, the default on Linux).
fn covers(listen: SocketAddr, want: SocketAddr) -> bool {
    let ip = listen.ip();
    listen.port() == want.port()
        && (ip == want.ip() || (ip.is_unspecified() && (ip.is_ipv6() || want.is_ipv4())))
}

/// What `run` logs when the join endpoint, at `join`, is not where the other controllers pass
/// join connections on to: the IP address of this controller's member record (`peer`) at port
/// 7444 ([`torngat_members::join_address`]). `None` as [`api_tls_warning`].
fn join_warning(join: SocketAddr, peer: Option<SocketAddr>) -> Option<String> {
    let want = torngat_members::join_address(peer?, torngat_members::JOIN_PORT);
    (!covers(join, want)).then(|| {
        format!(
            "the join endpoint (--join {join}) is not on {want}, where the other controllers \
             pass joins on when this one leads: with several controllers, listen on this \
             controller's peer address at port 7444 (--join {want}), or joins through another \
             controller fail"
        )
    })
}

#[derive(Parser)]
#[command(version = torngat_api::version::LONG, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new cluster with this node as its controller.
    Init {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// Node name, unique in the cluster.
        #[arg(long)]
        name: String,
        /// The fingerprint of the administrator's key (`torngatk1-sha256:<64 hex>`), which
        /// `torngat admin-key new` made and printed on the administrator's own machine: the key
        /// the API takes, kept as `admin`. No secret is made or written here.
        // A value that starts with `-` (a key file pasted by mistake) is taken as the value, which
        // the fingerprint check refuses without echoing it: clap would echo it whole. `armoured`
        // refuses armour first, before parsing; keep `allow_hyphen_values` for what it lets pass.
        #[arg(long, allow_hyphen_values = true)]
        admin_key: String,
        /// Whether nodes must hold their key in an attested TPM.
        #[arg(long, value_enum, default_value_t = TpmRequirement::Required)]
        tpm: TpmRequirement,
        /// TPM to use for this node's key.
        #[arg(long, default_value = DEFAULT_TCTI)]
        tpm_device: String,
        /// CA certificate(s) (PEM) trusted to issue TPM endorsement certificates; repeatable.
        /// Without any, TPM joins need a token pinned to the TPM (`tpm-pin`).
        #[arg(long)]
        tpm_ca: Vec<PathBuf>,
        /// Set the node up although the host's root file system is not sealed to its TPM, so that a
        /// stolen disk gives everything on it away (see `torngat-seal-root`).
        #[arg(long)]
        allow_unsealed_root: bool,
        /// Roles of this node, comma-separated: `controller`, `compute`, `storage`, `gateway`.
        /// Without `compute` no instance runs on this machine. An administrator changes them
        /// later with `torngat node set-roles`.
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [NodeRole::Controller, NodeRole::Compute])]
        roles: Vec<NodeRole>,
        /// Where the cluster's other controllers will reach this one (`ip` or `ip:port`, port
        /// 7445 by default; one of this machine's own addresses, which other members can reach):
        /// recorded with this node's membership of the store, and fixed from then on. Required:
        /// without it no other controller or standby controller could ever be added.
        #[arg(long, value_parser = torngat_api::node::parse_peer_address)]
        peer_address: SocketAddr,
        /// Whether nodes must prove at join that they booted with Secure Boot on, through
        /// components accepted by the Secure Boot certificates of this machine's own boot (which
        /// are recorded as the accepted ones). `auto`: required when TPMs are and this machine's
        /// boot shows them, otherwise optional.
        #[arg(long, value_enum, default_value_t = boot::BootAttestation::Auto)]
        boot_attestation: boot::BootAttestation,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
    /// Enroll this node into an existing cluster.
    Join {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// Controller host (name or IP address).
        #[arg(long)]
        controller: String,
        /// File holding the join token (keeps it out of the process list and shell history).
        #[arg(long)]
        token_file: PathBuf,
        /// Node name, unique in the cluster.
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = JOIN_PORT)]
        join_port: u16,
        #[arg(long, default_value_t = CONTROL_PORT)]
        control_port: u16,
        /// Where to keep the node key.
        #[arg(long, value_enum, default_value_t = TpmMode::On)]
        tpm: TpmMode,
        #[arg(long, default_value = DEFAULT_TCTI)]
        tpm_device: String,
        /// Set the node up although the host's root file system is not sealed to its TPM, so that a
        /// stolen disk gives everything on it away (see `torngat-seal-root`).
        #[arg(long)]
        allow_unsealed_root: bool,
    },
    /// Get a new certificate for this node's key with a renewal token, also once its certificate
    /// has expired. A running torngatd uses it from its next connection on.
    Renew {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// File holding the renewal token (keeps it out of the process list and shell history).
        #[arg(long)]
        token_file: PathBuf,
        /// Controller host (name or IP address) whose join endpoint to ask; default: the
        /// controller host this node uses. Any controller passes the renewal on to the leader,
        /// but the leader then counts it under that controller's address, one attempt a minute
        /// shared by all renewals through it: name the leader when renewing many nodes at once.
        #[arg(long)]
        controller: Option<String>,
        /// Port of the controller's join endpoint.
        #[arg(long, default_value_t = JOIN_PORT)]
        join_port: u16,
    },
    /// Make HOST:PORT (a controller's control endpoint, port 7443) the controller this node dials,
    /// and forget its list of controllers (stop torngatd first; root only): for a node that no
    /// controller of its list can serve any more, such as after a restore on another machine.
    SetController {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// The control endpoint, `host:port`.
        #[arg(value_name = "HOST:PORT")]
        controller: String,
    },
    /// Make a new recovery code, for backups made from now on (stop torngatd first).
    NewRecoveryCode {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
    /// Replace the administrator keys by this one, the others refused from then on (stop torngatd
    /// first; a controller that is the only voter of its store): the way back after a lost key,
    /// and the way to bring a cluster made before administrator keys across.
    SetAdminKey {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// The key's fingerprint, `torngatk1-sha256:<64 hex>` (`torngat admin-key new`).
        #[arg(allow_hyphen_values = true)]
        fingerprint: String,
        /// Its name in the cluster.
        #[arg(long, default_value = "admin")]
        name: String,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
    /// Set this machine up as the one controller of the cluster a backup was made of: on an empty
    /// state directory, or in place on a stopped node of that cluster (its name, key, volumes and
    /// instances kept; its copy of the store set aside). Every membership of the backup ends. Asks
    /// for the recovery code, not shown as it is typed.
    Restore {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        #[arg(long)]
        backup: PathBuf,
        #[arg(long, default_value = DEFAULT_TCTI)]
        tpm_device: String,
        /// Set the node up although the host's root file system is not sealed to its TPM, so that a
        /// stolen disk gives everything on it away (see `torngat-seal-root`).
        #[arg(long)]
        allow_unsealed_root: bool,
        /// Where the cluster's other controllers will reach this one (`ip` or `ip:port`, port
        /// 7445 by default), when it is not the address the backup holds (a machine with another
        /// address). Without it, the backup's is kept; required when the backup has none for
        /// this node (a backup made before member records, or of a controller without one):
        /// the restore is then refused before anything is written.
        #[arg(long, value_parser = torngat_api::node::parse_peer_address)]
        peer_address: Option<SocketAddr>,
        /// A standby controller of the backup to keep as a member of the restored cluster
        /// (repeatable). The others are ended and lose the role `standby-controller`. Restore
        /// prints the standbys the backup has.
        #[arg(long = "keep-standby", value_name = "NODE")]
        keep_standby: Vec<String>,
        /// The restored node's name, on an empty state directory (default: the name of the
        /// controller that made the backup). In place, the node keeps its own.
        #[arg(long)]
        name: Option<String>,
        /// The administrator's key fingerprint (`torngatk1-sha256:<64 hex>`), required for
        /// every restore, on an empty state directory and in place: it is the restored cluster's
        /// one administrator key, kept as `admin`; the backup's keys are not restored (a key
        /// removed since the backup does not come back).
        #[arg(long, allow_hyphen_values = true)]
        admin_key: String,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
    /// Disaster recovery only: make this stopped controller the only voter of its store when its
    /// cluster lost its majority for good (the other controllers off and never coming back), on
    /// a copy of its store, the original set aside untouched. Same cluster uid and member id;
    /// writes the other controllers made that this copy lacks are lost. Refused if any other
    /// voter answers. Asks for the first 8 digits of the cluster uid.
    RecoverStore {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// The node of a voter to go on without: each other voter, once (refused otherwise; the
        /// refusal lists them).
        #[arg(long, value_name = "NODE", required_unless_present = "show")]
        without: Vec<String>,
        /// A standby controller to keep as a member (repeatable): its node keeps the role and
        /// joins again under a new id. The others lose the role `standby-controller`.
        #[arg(long = "keep-standby", value_name = "NODE")]
        keep_standby: Vec<String>,
        /// The administrator's key fingerprint (`torngatk1-sha256:<64 hex>`): the recovered
        /// cluster's one administrator key, kept as `admin`; the stored keys are not kept.
        #[arg(long, allow_hyphen_values = true, required_unless_present = "show")]
        admin_key: Option<String>,
        /// Show what this controller's store holds (its vote, last entry and voters), read from
        /// a copy, and change nothing: to choose which surviving controller to recover.
        #[arg(long, conflicts_with_all = ["without", "keep_standby", "admin_key"])]
        show: bool,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
    /// This node's membership of the store (a standby controller).
    Member {
        #[command(subcommand)]
        cmd: MemberCmd,
    },
    /// Answer instances' DHCP on the datapath's DHCP port (run by the agent, sandboxed).
    DhcpServer {
        /// The tap on the node's bridge.
        #[arg(long)]
        tap: String,
        /// The leases the agent writes.
        #[arg(long)]
        leases: PathBuf,
    },
    /// Internal: the node's metadata service for guests, run by the agent in its sandbox.
    MetadataServer {
        #[arg(long)]
        listen: SocketAddr,
        /// The table the agent writes.
        #[arg(long)]
        table: PathBuf,
    },
    /// Print this machine's TPM endorsement key pin (for `ek_sha256` on a join token).
    TpmPin {
        #[arg(long, default_value = DEFAULT_TCTI)]
        tpm_device: String,
    },
    /// Run this node's agent (root): it starts the controller program
    /// (`torngat-controller.service`) on a member of the store.
    Run {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// The local socket the controller program asks on. Default: /run/torngat/agent.sock
        /// (with --controller-child: `agent.sock` in a directory beside --data, its name with
        /// `.run`).
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// This node's own control endpoint, which its list of controllers names on a
        /// controller; the controller program's --control must be the same.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], CONTROL_PORT)))]
        control: SocketAddr,
        /// Tests only, refused as root: the controller program runs as a child process of this
        /// one, as its user, in the directory beside --data, with --api-tls, --platform-api,
        /// --platform-api-tls, --control and --join below.
        #[arg(long, hide = true)]
        controller_child: bool,
        /// Tests only, refused as root: the controller program is started and stopped by the
        /// test, as systemd would (not this process's child); this one empties its directory, as
        /// a child, and serves the socket beside --data.
        #[arg(long, hide = true, conflicts_with = "controller_child")]
        controller_external: bool,
        /// With --controller-child only: the customers' program's --api-tls.
        #[arg(long, value_name = "ADDR", requires = "controller_child", hide = true)]
        api_tls: Option<SocketAddr>,
        /// With --controller-child only: the program's --platform-api.
        #[arg(long, value_parser = parse_loopback, requires = "controller_child", hide = true)]
        platform_api: Option<SocketAddr>,
        /// With --controller-child only: the program's --platform-api-tls.
        #[arg(long, value_name = "ADDR", requires = "controller_child", hide = true)]
        platform_api_tls: Option<SocketAddr>,
        /// With --controller-child only: the program's --join.
        #[arg(long, requires = "controller_child", hide = true)]
        join: Option<SocketAddr>,
        /// Tests only: every pool is a directory under DIR, volumes are files in it attached as
        /// loop devices, whatever the pool's driver. Nothing keeps the file system from filling up.
        #[arg(long, value_name = "DIR")]
        fake_storage: Option<PathBuf>,
        /// Room for volumes in each pool of --fake-storage.
        #[arg(long, default_value_t = 64, requires = "fake_storage")]
        fake_storage_gib: u64,
    },
    /// The controller program (#144 step 1, S1-6): the store, the cluster's keys and the peer
    /// listener of a member of the store, asked by the serving program (`serve`) over its
    /// sockets. Run by `torngat-controller.service` as the user
    /// torngat-controller, never as root; it asks the node's agent over its socket.
    Controller {
        /// Its state directory.
        #[arg(long, default_value = "/var/lib/torngat-controller")]
        data: PathBuf,
        /// The agent's socket.
        #[arg(long, default_value = torngat_local::SOCKET)]
        socket: PathBuf,
        /// Where a controller that stood down points nodes to the leader that refused its
        /// store's recovery: the serving program's --control, which does not listen then.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], CONTROL_PORT)))]
        control: SocketAddr,
        /// Ends when its standard input closes (the agent that started it as a child is gone).
        #[arg(long, hide = true)]
        with_parent: bool,
        /// Tests only: the seam's socket directories are DIR/serve, /schedule, /platform and /tenant,
        /// made by this program (mode 2750, its own group), and its sockets admit its own user.
        /// Without it (a node): those of /run/torngat-controller, made by root steps of its unit, for
        /// the users torngat-serving, torngat-scheduling, torngat-platform and torngat-tenant.
        #[arg(long, value_name = "DIR", hide = true)]
        seam_dir: Option<PathBuf>,
    },
    /// The serving program (#144 S2-6e): the control and join endpoints of a controller; on a member of
    /// the store that does not run the controller's services it waits. Run by `torngat-controller-serve.service` as the user torngat-serving, never as
    /// root; it asks the controller program over its sockets, and opens nothing until that one
    /// answers.
    Serve {
        /// Its state directory: its server key and certificate.
        #[arg(long, default_value = "/var/lib/torngat-controller-serve")]
        data: PathBuf,
        /// Moved to `torngatd tenant`: refused here.
        #[arg(long, hide = true, value_parser = moved_to_tenant)]
        api_tls: Option<std::convert::Infallible>,
        /// Moved to `torngatd platform`: refused here.
        #[arg(long, hide = true, value_parser = moved_to_platform)]
        platform_api: Option<std::convert::Infallible>,
        /// As --platform-api.
        #[arg(long, hide = true, value_parser = moved_to_platform)]
        platform_api_tls: Option<std::convert::Infallible>,
        /// Control endpoint for agents.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], CONTROL_PORT)))]
        control: SocketAddr,
        /// Join endpoint for new nodes.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], JOIN_PORT)))]
        join: SocketAddr,
        /// Ends when its standard input closes (the agent that started it as a child is gone).
        #[arg(long, hide = true)]
        with_parent: bool,
        /// Tests only: the controller program's --seam-dir, run by this program's own user.
        #[arg(long, value_name = "DIR", hide = true)]
        seam_dir: Option<PathBuf>,
    },
    /// The scheduling program (#144 S2-8c): the leader's passes over resources and the scheduler,
    /// on a controller. Run by `torngat-controller-schedule.service` as the user
    /// torngat-scheduling, never as root, with no network and no directory; it asks the controller
    /// program and hears of the nodes from the serving program, over their sockets, and opens
    /// nothing until the controller program answers.
    Schedule {
        /// Ends when its standard input closes (the agent that started it as a child is gone).
        #[arg(long, hide = true)]
        with_parent: bool,
        /// Tests only: the controller program's --seam-dir, run by this program's own user.
        #[arg(long, value_name = "DIR", hide = true)]
        seam_dir: Option<PathBuf>,
    },
    /// The operators' program (#571): the operators' API in a process of its own, on every member of
    /// the store. Run by `torngat-controller-platform.service` as the user torngat-platform, never as root; it asks the
    /// controller program over its socket, and opens nothing until that one answers.
    Platform {
        /// Its state directory: its server key and certificate, the platform's image uploads.
        #[arg(long, default_value = platform::DATA)]
        data: PathBuf,
        /// The operators' API's listener on this machine (`/v1/platform/...`), with TLS: a loopback
        /// address only, with no limit on refused requests.
        #[arg(long, default_value = "127.0.0.1:8081", value_parser = parse_loopback)]
        platform_api: SocketAddr,
        /// The operators' API's listener for operators on other machines, with TLS; it cannot be
        /// turned off. Default: this member's peer address, port 8444. Both of its listeners
        /// present `tls/platform-api.pem`, from the cluster CA, for `platform.torngat`. One that
        /// cannot be opened is tried again every 30 s, and nothing else waits for it.
        #[arg(long, value_name = "ADDR")]
        platform_api_tls: Option<SocketAddr>,
        /// Ends when its standard input closes (the agent that started it as a child is gone).
        #[arg(long, hide = true)]
        with_parent: bool,
        /// Tests only: the controller program's --seam-dir, run by this program's own user.
        #[arg(long, value_name = "DIR", hide = true)]
        seam_dir: Option<PathBuf>,
    },
    /// The customers' program (#571): the customers' API in a process of its own, on a controller.
    /// Run by `torngat-controller-tenant.service` as the user torngat-tenant, never as root; it asks
    /// the controller program over its socket, and opens nothing until that one answers.
    Tenant {
        /// Its state directory: its server key and certificate, image uploads.
        #[arg(long, default_value = tenant::DATA)]
        data: PathBuf,
        /// The customers' API's listener (`/v1/orgs/...`), with TLS; it cannot be turned off. It
        /// presents `tls/api.pem`, from the cluster CA, for `api.torngat` (made at start if missing).
        #[arg(long, value_name = "ADDR",
              default_value_t = SocketAddr::from(([0, 0, 0, 0], API_TLS_PORT)))]
        api_tls: SocketAddr,
        /// The customers' API's listener for browsers, with TLS, open while this controller leads. It
        /// presents the operator's certificate; there is none without the file `names` (--sites).
        #[arg(long, value_name = "ADDR",
              default_value_t = SocketAddr::from(([0, 0, 0, 0], API_BROWSERS_PORT)))]
        api_browsers: SocketAddr,
        /// Where the operator puts the names of the web interface (`names`) and the certificate of the
        /// API's name (`tls/api/cert.pem`, `key.pem`). Without `names` nobody signs in in a browser.
        #[arg(long, value_name = "DIR", default_value = sites::DIR)]
        sites: PathBuf,
        /// Ends when its standard input closes (the agent that started it as a child is gone).
        #[arg(long, hide = true)]
        with_parent: bool,
        /// Tests only: the controller program's --seam-dir, run by this program's own user.
        #[arg(long, value_name = "DIR", hide = true)]
        seam_dir: Option<PathBuf>,
        /// Tests only: every identity provider is at this address, whatever its name.
        #[cfg(feature = "test-util")]
        #[arg(long, value_name = "ADDR", hide = true)]
        providers_at: Option<SocketAddr>,
    },
    /// The program of the web interface's pages (#558): gives browsers its files under the two names
    /// that the operator wrote, and nothing else. Run by `torngat-web.service` as the user torngat-web,
    /// never as root.
    Web {
        /// Where it listens, with TLS. Its unit lets it have port 443 alone: another one goes into
        /// `SocketBindAllow=` too.
        #[arg(long, value_name = "ADDR",
              default_value_t = SocketAddr::from(([0, 0, 0, 0], PAGES_PORT)))]
        listen: SocketAddr,
        /// Where the operator puts the names of the web interface (`names`) and the certificate of its
        /// pages (`tls/pages/cert.pem`, `key.pem`).
        #[arg(long, value_name = "DIR", default_value = sites::DIR)]
        sites: PathBuf,
        /// The built pages, with the headers that they are given with (`sites.json`).
        #[arg(long, value_name = "DIR", default_value = web::PAGES)]
        pages: PathBuf,
    },
    /// Empties what an ended membership left in the controller program's directory (its store,
    /// member directory and key, the keys a leader needs), once the agent says the node holds no
    /// membership, and only with the program's own evidence that it ended. Run by
    /// `torngat-controller-wipe.service` for the agent.
    #[command(name = "controller-wipe", hide = true)]
    ControllerWipe {
        #[arg(long, default_value = "/var/lib/torngat-controller")]
        data: PathBuf,
        #[arg(long, default_value = torngat_local::SOCKET)]
        socket: PathBuf,
    },
    /// Empties what an ended membership left in the serving program's directory (its server keys
    /// and certificates, image uploads). Run by `torngat-controller-serve-wipe.service`, for the
    /// agent or `member reset`, only once the controller program's directory was emptied.
    #[command(name = "serve-wipe", hide = true)]
    ServeWipe {
        #[arg(long, default_value = "/var/lib/torngat-controller-serve")]
        data: PathBuf,
    },
    /// Empties what an ended membership left in the operators' program's directory, as `serve-wipe`
    /// does the serving program's. Run by `torngat-controller-platform-wipe.service`.
    #[command(name = "platform-wipe", hide = true)]
    PlatformWipe {
        #[arg(long, default_value = platform::DATA)]
        data: PathBuf,
    },
    /// Empties what an ended membership left in the customers' program's directory, as `serve-wipe`
    /// does the serving program's. Run by `torngat-controller-tenant-wipe.service`.
    #[command(name = "tenant-wipe", hide = true)]
    TenantWipe {
        #[arg(long, default_value = tenant::DATA)]
        data: PathBuf,
    },
    /// The controller half of an offline command (#144 step 1, S1-7a): run by the command, as the
    /// controller's user, on the controller's directory; it talks to the command on its standard
    /// input and output.
    #[command(name = "controller-half", hide = true)]
    ControllerHalf {
        #[arg(long, default_value = "/var/lib/torngat-controller")]
        data: PathBuf,
    },
    /// Write a new host image to this node's other slot, show how an update went, or cancel a
    /// staged one (root only).
    #[command(name = "host-update")]
    HostImage {
        #[command(subcommand)]
        cmd: HostUpdateCmd,
    },
    /// Holds the node key for `run`, which starts it: requests on standard input, answers on
    /// standard output.
    #[command(hide = true)]
    TpmHelper {
        #[arg(long)]
        tcti: String,
    },
    /// Asks the instances' guests to shut down and waits for them, then stops what is left: run by
    /// `torngat-guests.service` when the node shuts down (`torngatd` itself leaves them running).
    #[command(hide = true)]
    StopGuests {
        /// How long a guest has to shut down.
        #[arg(long, default_value_t = 90)]
        timeout_secs: u64,
    },
}

#[derive(Subcommand)]
enum MemberCmd {
    /// Clear this node's copy of the store, with torngatd stopped (root only): removes the member
    /// section of node.json, the store and member directories, and the keys a controller holds;
    /// nothing else. On a controller (one of a cluster replaced by a restore) it asks for a
    /// confirmation first and makes it a plain node. After a
    /// restore, run it on each controller and standby controller the restore names.
    Reset {
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// On a controller: the control endpoint (`host:port`) it dials once it is a plain node.
        /// Required on the cluster's first controller, which has none in its node.json.
        #[arg(long, value_name = "HOST:PORT")]
        controller: Option<String>,
        /// Delete the copies of old stores that a restore in place set aside (in `replaced/`),
        /// after a confirmation, and nothing else.
        #[arg(long, conflicts_with = "controller")]
        replaced: bool,
        /// Tests only, refused as root: the controller half runs as a child process of this
        /// one, as its user, in the directory beside --data.
        #[arg(long, hide = true)]
        controller_child: bool,
    },
}

#[derive(Subcommand)]
enum HostUpdateCmd {
    /// Write the signed host image in DIR (the files of one version, as the build makes them) to
    /// the slot this node did not boot from, and make it the next boot, once. The version must be
    /// the one an administrator set for this node (`torngat node set-host-version`). Does not
    /// reboot.
    Stage {
        /// The directory with the boot image and the three partition files.
        dir: PathBuf,
        #[arg(long, default_value = "/var/lib/torngat")]
        data: PathBuf,
        /// Control endpoint of this node, if it is a controller node and not the default.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], CONTROL_PORT)))]
        control: SocketAddr,
    },
    /// Show the versions this node runs and holds, and how the last update went.
    Status,
    /// Cancel the version of the last stage that this machine has not started since: remove its
    /// boot image, empty its slot and delete the record. Also cleans a stage that was cut short.
    Cancel,
}

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// `init --roles`: the roles of the cluster's first node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum NodeRole {
    Controller,
    Compute,
    Storage,
    Gateway,
}

impl From<NodeRole> for torngat_api::node::Role {
    fn from(r: NodeRole) -> Self {
        match r {
            NodeRole::Controller => Self::Controller,
            NodeRole::Compute => Self::Compute,
            NodeRole::Storage => Self::Storage,
            NodeRole::Gateway => Self::Gateway,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum TpmRequirement {
    /// Only attested TPM-held node keys may join.
    Required,
    /// File keys are allowed too (lower assurance).
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Controller,
    Agent,
}

/// `node.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeConfig {
    role: Role,
    name: Name,
    /// `host:port` of the control endpoint (agent nodes).
    controller: Option<String>,
    #[serde(default)]
    key: KeyConfig,
    /// Its membership of the store's Raft group: every controller, and a node made a non-voting
    /// member ([`member::MemberConfig`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<member::MemberConfig>,
    /// The membership whose copy `torngatd member reset` cleared ([`member::Cleared`]): a join of
    /// that cluster at that id or a lower one is not taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cleared_member: Option<member::Cleared>,
}

fn private_dir(p: &Path) -> Res<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Whether `p` is there, a link itself whatever it names; one that cannot be looked at counts as
/// there.
fn may_exist(p: &Path) -> bool {
    !matches!(p.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// The state root: traversable by the QEMU user, not listable.
fn data_root(p: &Path) -> Res<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o711))?;
    Ok(())
}

/// Writes a new 0600 file; never overwrites.
fn write_private(path: &Path, data: &[u8]) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Removes the file `path` if there is one. Whether there was.
pub(crate) fn remove_if_any(path: &Path) -> Res<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

fn node_name(raw: &str) -> Res<Name> {
    Name::new(raw).map_err(|e| format!("invalid node name {raw:?}: {e}").into())
}

/// A directory held by [`hold`], let go when dropped. Unlocked, not only closed: a process started
/// by another thread holds a copy of the descriptor, and the `flock` with it, until it executes its
/// program, so a directory only closed could still be found busy just after (#139).
#[derive(Debug)]
struct Held(std::fs::File);

impl Drop for Held {
    fn drop(&mut self) {
        // Nothing to do on an error: the close lets it go.
        let _ = self.0.unlock();
    }
}

/// Holds `data`, the node's state directory, for as long as the [`Held`] returned lives: an
/// exclusive `flock` on the directory itself, which `run` holds while the daemon runs (released
/// with the process), the node halves of the offline commands ([`offline::node_half`]) take before
/// they read or change anything, and `join`, `init` and `restore` before they make or write a key
/// (#227, through [`hold_fresh`]); the controller program and the controller halves take the
/// controller's directory the same way ([`hold_controller_dir`]). Refused with [`Busy`] while
/// another process holds it, as [`hold`] and [`hold_fresh`] are.
fn hold_state(data: &Path) -> Res<Held> {
    hold(data, STOP_FIRST)
}

/// [`hold_state`], refused with a [`Busy`] that says `busy`.
fn hold(data: &Path, busy: &'static str) -> Res<Held> {
    let dir = std::fs::File::open(data).map_err(|e| format!("{}: {e}", data.display()))?;
    match dir.try_lock() {
        Ok(()) => Ok(Held(dir)),
        Err(std::fs::TryLockError::WouldBlock) => Err(Box::new(Busy(data.to_path_buf(), busy))),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", data.display()).into()),
    }
}

/// [`hold`], then `fresh` (the command's check for a node already there) again under it: a
/// `join`, `init` or `restore` may have set up the node between the command's first check and
/// the lock (#227). The directory is let go when `fresh` refuses.
fn hold_fresh(data: &Path, busy: &'static str, fresh: fn(&Path) -> Res<()>) -> Res<Held> {
    let held = hold(data, busy)?;
    #[cfg(test)]
    if let Some(meanwhile) = tests::SET_UP_MEANWHILE.take() {
        meanwhile(data);
    }
    fresh(data)?;
    Ok(held)
}

/// The first check of `init` and of a `restore` on an empty state directory, before they hold it
/// or write anything ([`fresh_node`] again once they hold it, through [`hold_fresh`]): a node
/// already there is refused as such (exit 1), even while its daemon runs. An `identity/` without
/// a node is a command's still running if another process holds the directory (a join holds it
/// before it makes `identity/`): busy, exit 75 (owner's decision Q219 a); otherwise what an
/// interrupted setup left (a partial setup). The lock is only tried, never kept.
fn fresh_node_or_busy(data: &Path) -> Res<()> {
    fresh(data)?;
    if data.join("identity").exists() {
        drop(hold_state(data)?);
        // A node may have been completed since the first look, or this is a partial setup.
        fresh_node(data)?;
    }
    Ok(())
}

/// [`hold`] for the controller program's directory ([`controller_dir`]), which no join takes.
fn hold_controller_dir(cdata: &Path) -> Res<Held> {
    hold(cdata, STOP_CONTROLLER)
}

/// What [`Busy`] says on a node's state directory: the daemon, an offline command or a join holds
/// it.
const STOP_FIRST: &str = "torngatd is running on this state directory (stop it first: \
                          `systemctl stop torngatd torngat-controller`), or a torngatd join \
                          is (wait for it to end)";
/// What it says on the controller program's directory, which no join takes.
const STOP_CONTROLLER: &str = "torngatd is running on this state directory (stop it first: \
                               `systemctl stop torngatd torngat-controller`)";
/// What it says to `join`: most likely another join holds it, which ends by itself.
const WAIT_FOR_JOIN: &str =
    "another torngatd join (or torngatd) holds this state directory: wait for it to end";

/// [`hold_state`] refused: another process holds the state directory `.0`; `.1` says what to do.
/// `torngatd` ends with [`EXIT_BUSY`] on it.
#[derive(Debug)]
struct Busy(PathBuf, &'static str);

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0.display(), self.1)
    }
}

impl std::error::Error for Busy {}

/// The controller program's state directory for the node whose state directory is `data`: beside
/// it, its name with `-controller` (`/var/lib/torngat-controller` for `/var/lib/torngat`, as
/// `torngat-controller.service`'s `StateDirectory=` makes it). The offline commands take it from
/// there (#144 step 1, S1-6).
pub(crate) fn controller_dir(data: &Path) -> Res<PathBuf> {
    let mut name = data
        .file_name()
        .ok_or_else(|| format!("{}: the state directory has no name", data.display()))?
        .to_os_string();
    name.push("-controller");
    Ok(data.with_file_name(name))
}

/// Refuses to set up over an existing state directory.
fn fresh(data: &Path) -> Res<()> {
    if data.join("node.json").exists() {
        return Err(format!(
            "{} already holds a node; remove it to start over",
            data.display()
        )
        .into());
    }
    Ok(())
}

/// The node half of `init` and of a `restore` on an empty state directory: refuses a node, and
/// what an interrupted setup left in the node's directory `data` (its identity), naming both
/// directories to remove (owner's decision S7-8 a).
fn fresh_node(data: &Path) -> Res<()> {
    fresh(data)?;
    if data.join("identity").exists() {
        return Err(offline::partial_setup(data)?.into());
    }
    Ok(())
}

/// Their controller half: refuses what an interrupted setup left in the controller's directory
/// `cdata`.
fn fresh_controller(cdata: &Path) -> Res<()> {
    if CONTROLLER_STATE.iter().any(|d| cdata.join(d).exists()) {
        return Err(format!(
            "{} holds a partial setup (of an `init` or a `restore` cut short): remove it, and the \
             node's state directory if it holds one too (its identity/), to start over",
            cdata.display()
        )
        .into());
    }
    Ok(())
}

/// `host` is a name, an IPv4 address or an IPv6 address (bare or in brackets), without a port.
fn host_port(host: &str, port: u16) -> Res<String> {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Some(v6) = bare {
        v6.parse::<std::net::Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 address {host:?}"))?;
        return Ok(format!("{host}:{port}"));
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(format!("[{host}]:{port}"));
    }
    if host.is_empty() || host.contains(':') || host.contains('/') {
        return Err(format!(
            "--controller takes a host name or address without a port (got {host:?}); \
             use --join-port / --control-port for ports"
        )
        .into());
    }
    Ok(format!("{host}:{port}"))
}

/// Writes a 0600 file, replacing any previous one atomically (temp file + rename), and durably
/// (the directory is synced after the rename).
pub(crate) fn replace_private(path: &Path, data: &[u8]) -> Res<()> {
    torngat_agent::replace_private(path, data)
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

/// Whether opening a store may make a new cluster of it.
#[derive(Clone, Copy)]
enum Cluster {
    /// `init` and `restore` only: a store that is not initialized gets a cluster uid, if it has
    /// none, and is initialized as a single-voter cluster.
    New,
    /// Every other opening: the store must be initialized and have its cluster uid file. Nothing
    /// is created.
    Existing,
}

/// Opens this controller's store, the only voter of its cluster, as Raft id `id` (its member
/// record's: the first member's for `init` and `restore`, which make it), without a network. The
/// cluster uid file is checked before anything else. Only `Cluster::New` makes a cluster, and
/// makes its uid before the store is initialized, so that an initialized store always has one;
/// with `Cluster::Existing` a store that is not initialized is refused, and so is an initialized
/// one without its uid file.
async fn open_store(
    data: &Path,
    cluster: Cluster,
    id: torngat_store::NodeId,
) -> Res<torngat_store::Store> {
    let store = open_store_unled(data, cluster, id, torngat_store::default_config()).await?;
    leading(&store).await?;
    Ok(store)
}

/// [`open_store`] without waiting for this voter to lead, with the Raft settings `config`.
async fn open_store_unled(
    data: &Path,
    cluster: Cluster,
    id: torngat_store::NodeId,
    config: openraft::Config,
) -> Res<torngat_store::Store> {
    use torngat_store::ClusterUid;
    let dir = data.join("store");
    private_dir(&dir)?;
    let file = dir.join(torngat_store::cluster::FILE);
    let uid = ClusterUid::read(&dir).map_err(|e| format!("{}: {e}", file.display()))?;
    let store =
        torngat_store::Store::open(&dir, id, config, torngat_store::nonet::NoNetwork).await?;
    let initialized = store.raft().is_initialized().await?;
    let refusal = match (cluster, initialized, uid.is_some()) {
        (Cluster::Existing, false, _) => Some(format!(
            "{}: the store is not initialized: this is not a controller that was set up (use \
             `torngatd init` or `torngatd restore` to make one)",
            dir.display()
        )),
        (_, true, false) => Some(format!(
            "{}: the store is initialized but has no cluster uid file (it was removed, or the \
             store is damaged): refusing to open it",
            file.display()
        )),
        _ => None,
    };
    if let Some(refusal) = refusal {
        store.shutdown().await?;
        return Err(refusal.into());
    }
    if !initialized {
        if uid.is_none() {
            ClusterUid::from_bytes(torngat_pki::random()?)
                .create(&dir)
                .map_err(|e| format!("{}: {e}", file.display()))?;
        }
        store
            .initialize(BTreeMap::from([(id, torngat_store::Node::default())]))
            .await?;
    }
    Ok(store)
}

/// The administrator key that `init`, `restore` and `set-admin-key` keep: the fingerprint given
/// (checked before anything is written), under `name`.
pub(crate) fn admin_keys_from(
    fingerprint: &str,
    name: &str,
) -> Res<torngat_apiserver::admin_keys::AdminKeys> {
    let fp = torngat_pki::admin::AdminFingerprint::parse(fingerprint)
        .map_err(|e| format!("the administrator key: {e}"))?;
    let name = Name::new(name).map_err(|e| format!("invalid key name {name:?}: {e}"))?;
    Ok(torngat_apiserver::admin_keys::AdminKeys::one(name, fp))
}

/// The name `init` and `restore` give the administrator key.
pub(crate) const ADMIN_KEY_NAME: &str = "admin";

/// `set-admin-key` on the node whose state directory is `data`, its controller half in this
/// process, on the controller's directory beside it (tests).
#[cfg(test)]
async fn set_admin_key_cmd(data: PathBuf, fingerprint: &str, name: &str) -> Res<()> {
    let launch = offline::Launch::in_process(controller_dir(&data)?, false);
    offline::node_half::set_admin_key(&data, fingerprint, name, &launch)
}

/// The writes of `set-admin-key` on `store`: first the admin token's digest of a version before
/// administrator keys is deleted ([`torngat_apiserver::admin_keys::former_token_key`]), then the
/// keys are replaced by `keys` (a compare-and-swap on the value read, or on its absence). In that
/// order, a run cut between the two leaves no digest beside the new keys: a binary of that
/// version refuses the store whatever the outcome (it fails closed), and a run again converges.
async fn replace_admin_keys(
    store: &torngat_store::Store,
    keys: &torngat_apiserver::admin_keys::AdminKeys,
) -> Res<()> {
    use torngat_apiserver::admin_keys::{admin_keys_key, former_token_key};
    use torngat_store::Precondition;
    store
        .delete(former_token_key()?, Precondition::None)
        .await?;
    let key = admin_keys_key()?;
    let precondition = match store.get(&key).await? {
        Some(v) => Precondition::Revision(v.revision),
        None => Precondition::Absent,
    };
    store.put(key, keys.encode()?, precondition).await?;
    Ok(())
}

/// Waits until `store`, the one voter of its cluster, leads.
async fn leading(store: &torngat_store::Store) -> Res<()> {
    store
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .current_leader(store.id(), "single node leader")
        .await?;
    Ok(())
}

/// The cluster uid of the store in `data`, which `init` and `restore` have just made.
fn store_uid(data: &Path) -> Res<torngat_store::ClusterUid> {
    torngat_store::ClusterUid::read(&member::store_dir(data))?
        .ok_or_else(|| "the store has no cluster uid".into())
}

fn platform_key_path(data: &Path) -> PathBuf {
    data.join("keys/platform.key")
}

/// Creates it if the cluster never had one.
async fn load_platform_key(
    store: &torngat_store::Store,
    data: &Path,
) -> Res<torngat_keys::PlatformKey> {
    private_dir(&data.join("keys"))?;
    Ok(torngat_controller::volume_keys::load_platform_key(store, &platform_key_path(data)).await?)
}

/// Directories of a controller in the controller's directory, besides the `node.json` (in the
/// node's) that marks it complete; the node's `identity/` is the other.
const CONTROLLER_STATE: [&str; 3] = ["pki", "store", "keys"];

/// The controller program's exit status when it refuses to start because a recovery of the store
/// was cut short (`recover.json`): the agent reads it from the unit (or its child) and reports it
/// in the node's status (`status.controller_refusal`). Pinned: the agent and the program of one
/// release agree on it, and a change is a change of what a node reports
/// (`the_exit_status_of_a_recovery_cut_short_is_pinned`). Not one of systemd's own (200 and above)
/// nor 1 or 2 (any failure, a bad command line).
pub(crate) const EXIT_RECOVERY_CUT_SHORT: u8 = 78;
/// The exit status of `torngatd` refused because another process holds the state directory it
/// holds itself ([`Busy`], from [`hold_state`], [`hold`] or [`hold_fresh`]): every command that
/// takes it, `run`, `join`, the controller program and the offline commands' halves included
/// (owner's decision Q62 a). An offline command whose controller half ends so still ends with 1:
/// the node half reports the half's end as an error of its own. The agent reads it from the wipe's
/// unit (or its child) and reports the membership `clearing` with the reason `busy` (RR-2, #240,
/// owner's decision Q50 a).
/// Pinned as [`EXIT_RECOVERY_CUT_SHORT`] is (`the_wipe_s_exit_statuses_are_pinned`).
pub(crate) const EXIT_BUSY: u8 = 75;
/// The exit status of `torngatd controller-wipe` refused for want of the controller program's
/// evidence that its membership ended ([`kept::NoEvidence`]): reported `clearing` with the reason
/// `no_evidence`. Pinned with the others.
pub(crate) const EXIT_NO_EVIDENCE: u8 = 77;

/// The exit status of `torngatd` for its error `e`.
fn exit_status(e: &(dyn std::error::Error + 'static)) -> u8 {
    if e.is::<program::CutShort>() {
        EXIT_RECOVERY_CUT_SHORT
    } else if e.is::<Busy>() {
        EXIT_BUSY
    } else if e.is::<kept::NoEvidence>() {
        EXIT_NO_EVIDENCE
    } else {
        1
    }
}

/// The controller half of `init` and of a `restore` on an empty state directory: writes the CA in
/// the controller's directory `cdata` (the server certificates are the serving program's, which
/// makes their keys at its first start: #144 S2-6e), and signs the node's certificate for the key
/// its node half made (`key`). The operator is the trust root for the node key, enrolled without
/// the join's attestation; its attestation key (a TPM key's, `ak`, checked by [`own_ak::take`]) is
/// recorded. Its identity record, and its certificate chain for the node half to write.
fn set_up_controller(
    cdata: &Path,
    ca: &Ca,
    (name, node_uid): (&Name, uuid::Uuid),
    key: &offline::wire::KeyMade,
    ak: Option<&own_ak::OwnAk>,
) -> Res<(torngat_pki::NodeIdentity, String)> {
    let pki = cdata.join("pki");
    private_dir(&pki)?;
    ca.save(&pki)?;
    let me = ca.sign_node_csr(&key.csr, name)?;
    // The node's unique id, which its node record gets too (#181).
    let mut identity = me.identity(key.storage, node_uid)?;
    identity.ek_sha256.clone_from(&key.ek_sha256);
    identity.ak_sha256 = ak.map(|a| a.ak_sha256.clone());
    Ok((identity, me.chain_pem))
}

/// The settings of a store as stored (`None`: not there), for [`check_stored_settings`].
pub(crate) struct StoredSettings<'a> {
    /// The TPM vendor roots.
    pub roots: Option<&'a [u8]>,
    /// The cluster level.
    pub level: Option<&'a [u8]>,
}

/// Refuses a store (`what`: this controller's, or a backup's) without the settings that a
/// controller set up by an earlier version does not have there, or with one in a form this
/// version does not read: the TPM vendor roots and the cluster level. `init` writes both, and a
/// backup carries them (`restore` keeps the backup's level). The administrator keys are checked
/// apart ([`check_admin_keys`]): a store without them is brought across, not set up again.
fn check_stored_settings(s: StoredSettings<'_>, what: &str) -> Res<()> {
    let missing = if s
        .roots
        .is_none_or(|r| torngat_controller::tpm_roots::decode(r).is_err())
    {
        "the TPM vendor roots"
    } else if let Some(stored) = s.level.and_then(|l| torngat_members::level::decode(l).ok()) {
        // A store of a later release than this one: its members have moved on.
        return match torngat_controller::level::own() {
            Some(own) if stored.level > own => Err(format!(
                "{what} holds the cluster level {}, above this release ({own}): use a release of \
                 at least {}",
                stored.level, stored.level
            )
            .into()),
            _ => check_peer_number(torngat_peer::PEER_PROTOCOL, stored.level),
        };
    } else {
        "the cluster level"
    };
    Err(format!(
        "{what} does not hold {missing} in a form this version reads: it was made by an earlier \
         version, which this one does not take. {SET_UP_AGAIN}"
    )
    .into())
}

/// Refuses this controller's store when it holds no administrator keys this version reads: one made
/// before them (alpha: no migration), with the one way across that keeps the cluster.
fn check_admin_keys(value: Option<&[u8]>) -> Res<()> {
    if value
        .and_then(torngat_apiserver::admin_keys::AdminKeys::decode)
        .is_some()
    {
        return Ok(());
    }
    Err(
        "this controller's store holds no administrator keys this version reads: it was made \
         before administrator keys (the admin token is no longer taken). Make a key on your own \
         machine (torngat admin-key new), then, with torngatd stopped, run torngatd set-admin-key \
         <its fingerprint> on this controller if it is the only voter of its store; with several \
         voters, restore a backup with --admin-key, or set the cluster up again."
            .into(),
    )
}

/// Refuses a store (`what`) holding a node identity without a node id (#181): one made by an
/// earlier release, whose nodes this release would serve no one of (an identity without one
/// admits no caller). `identities`: the values under [`torngat_controller::keys::node_identities`];
/// one that does not decode is left to the checks that read it.
pub(crate) fn check_node_uids<'a>(
    identities: impl IntoIterator<Item = &'a [u8]>,
    what: &str,
) -> Res<()> {
    let old = identities.into_iter().any(|v| {
        serde_json::from_slice::<torngat_pki::NodeIdentity>(v).is_ok_and(|i| i.node_uid.is_none())
    });
    if old {
        return Err(format!(
            "{what} holds a node identity without a node id: it was made by an earlier version; \
             set the cluster up again"
        )
        .into());
    }
    Ok(())
}

/// Refuses a stored `level` whose peer protocol number this member (peer numbers `own` and
/// `own - 1`) does not accept: it would not understand the other members, nor they it.
pub(crate) fn check_peer_number(own: u32, level: torngat_members::level::Level) -> Res<()> {
    let wanted = torngat_members::level::peer_protocol(level);
    torngat_peer::accepts(own, wanted).map_err(|_| {
        format!(
            "the cluster level {level} asks members to speak peer protocol {wanted}, which this \
             release (protocol {own}) does not accept: update one release at a time, and release \
             the hold on the level before the next update"
        )
        .into()
    })
}

/// What a refusal of a controller or a backup of an earlier version says it costs to go on.
pub(crate) const SET_UP_AGAIN: &str = "Setting the controller up again (torngatd init) makes a \
    new cluster, with a new CA and a new platform key: every node must join it again, and the \
    data on the old cluster's encrypted volumes can no longer be read. To keep that data, stay on \
    the earlier version of torngatd (or restore with it). See the operator documentation, \
    \"Updates and changes\".";

/// Refuses to put secrets on a root file system that does not protect them. What it found, for
/// the join to state it.
fn check_root_sealed(allow_unsealed: bool) -> Res<DiskProtection> {
    let found = disk_protection();
    let why = match found {
        DiskProtection::NoMarker => return Ok(found),
        DiskProtection::Provisional => {
            "is not sealed to this machine's TPM yet: run torngat-seal-root first"
        }
        DiskProtection::Unprotected => {
            "has its key on the boot partition, as this machine has no TPM: anyone with the disk can read it"
        }
    };
    if allow_unsealed {
        eprintln!("WARNING: the root file system {why}");
        return Ok(found);
    }
    Err(format!("the root file system {why} (--allow-unsealed-root accepts that)").into())
}

fn read_line() -> Res<zeroize::Zeroizing<String>> {
    let mut s = zeroize::Zeroizing::new(String::with_capacity(256));
    std::io::stdin().read_line(&mut s)?;
    Ok(s)
}

/// Reads a recovery code the operator types, not shown on a terminal ([`hidden::read_hidden`]).
fn read_code() -> Res<zeroize::Zeroizing<String>> {
    hidden::read_hidden(std::io::stdin(), &mut std::io::stdin().lock())
}

/// Opens a stopped controller's store (in the controller's directory `cdata`, which the caller
/// holds, as the controller program holds it) for an offline command's controller half, as its
/// one voter; `cfg` is the node's `node.json`. Refused when a recovery was cut short, the node is
/// not a member, its store is of another cluster, cannot be opened (the controller program holds
/// it), or whose store's membership is not this one voter alone (an offline write on one of
/// several voters would not be the cluster's). Opened with [`torngat_store::offline_config`]
/// (no leader restore), so that a refusal leaves the store as it was: no vote saved (#235).
pub(crate) async fn open_offline(cdata: &Path, cfg: &NodeConfig) -> Res<torngat_store::Store> {
    recover::refuse_if_cut(cdata)?;
    let m = member::of(cfg)?.ok_or("this node is not a member of the store")?;
    member::check_cluster(cdata, m)?;
    let config = torngat_store::offline_config();
    let store = open_store_unled(cdata, Cluster::Existing, m.id, config)
        .await
        .map_err(|e| {
            format!(
                "cannot open the store, is torngatd running? Stop both units first: `systemctl \
                 stop torngatd torngat-controller` ({e})"
            )
        })?;
    let ready = async {
        {
            let voters: Vec<torngat_store::NodeId> = store
                .raft()
                .with_raft_state(|st| {
                    st.membership_state
                        .effective()
                        .membership()
                        .voter_ids()
                        .collect()
                })
                .await?;
            let refused = if !voters.contains(&store.id()) {
                Some(
                    "this controller is not a voter of its store: a change made offline here \
                     would not be the cluster's (this command runs on a controller that is the \
                     only voter of its store)"
                        .to_owned(),
                )
            } else if voters.len() > 1 {
                Some(format!(
                    "the store has {} voters: a change made offline on one of them would not be \
                     the cluster's (this command runs on a controller that is the only voter of \
                     its store)",
                    voters.len()
                ))
            } else {
                None
            };
            if let Some(why) = refused {
                return Err::<(), Box<dyn std::error::Error + Send + Sync>>(why.into());
            }
        }
        leading(&store)
            .await
            .map_err(|e| format!("this controller could not lead its store alone ({e})").into())
    };
    if let Err(e) = ready.await {
        // The refusal first, whatever stopping the store does.
        return Err(match store.shutdown().await {
            Ok(()) => e,
            Err(s) => format!("{e} (stopping the store failed too: {s})").into(),
        });
    }
    Ok(store)
}

/// `new-recovery-code` on the node whose state directory is `data`, its controller half in this
/// process, on the controller's directory beside it (tests).
#[cfg(test)]
async fn new_recovery_code(data: PathBuf) -> Res<()> {
    let launch = offline::Launch::in_process(controller_dir(&data)?, false);
    offline::node_half::new_recovery_code(&data, &launch)
}

async fn join(
    data: PathBuf,
    controller: String,
    token_file: PathBuf,
    name: String,
    (join_port, control_port): (u16, u16),
    (tpm, tpm_device): (TpmMode, String),
    root: DiskProtection,
) -> Res<()> {
    let name = node_name(&name)?;
    fresh(&data)?;
    let token = zeroize::Zeroizing::new(std::fs::read_to_string(&token_file)?);
    let join_addr = host_port(&controller, join_port)?;
    let control_addr = host_port(&controller, control_port)?;
    let key_cfg = node_key::choose(tpm, &tpm_device)?;
    data_root(&data)?;
    // One join at a time on a state directory (#227): held until the join ends, before any key
    // is made, resumed or written.
    let _held = hold_fresh(&data, WAIT_FOR_JOIN, fresh)?;
    let ident = data.join("identity");
    private_dir(&ident)?;
    let (key, resume) = node_key::create_or_resume(&ident, &key_cfg, node_key::SaveTpmKey::AtJoin)?;
    if resume {
        println!(
            "Resuming with the existing {key_cfg} key in {}.",
            ident.display()
        );
    }
    let enrolled =
        torngat_agent::join::join(&join_addr, token.trim(), &name, &key, resume, root).await?;
    replace_private(&ident.join("ca.pem"), enrolled.ca_pem.as_bytes())?;
    replace_private(&ident.join("node.pem"), enrolled.cert_chain_pem.as_bytes())?;
    let cfg = NodeConfig {
        role: Role::Agent,
        name: name.clone(),
        controller: Some(control_addr),
        key: key_cfg.clone(),
        member: None,
        cleared_member: None,
    };
    write_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    println!(
        "Joined as {name} ({key_cfg} key). The token is used up; you can delete {}.",
        token_file.display()
    );
    println!(
        "Start this node with: torngatd run --data {}",
        data.display()
    );
    Ok(())
}

/// `addr` (`host:port`, as `node.json` keeps the controller) with another port.
fn with_port(addr: &str, port: u16) -> Res<String> {
    let (host, _) = addr
        .rsplit_once(':')
        .filter(|(h, _)| !h.is_empty())
        .ok_or_else(|| format!("invalid controller address {addr:?}"))?;
    Ok(format!("{host}:{port}"))
}

/// The address this node's agent is configured with: the controller address its `node.json`
/// names (an agent node, and a voter that was one), else, on a controller, its own
/// ([`own_endpoint`]), else, on a plain node without one (a former first controller that left),
/// the first other controller of its list in `data` ([`listed_controller`]). Tried after its own
/// endpoint and its list ([`torngat_agent::controllers`]), unless the list has it.
fn controller_url(cfg: &NodeConfig, data: &Path, control: SocketAddr) -> Res<String> {
    Ok(match (&cfg.role, &cfg.controller) {
        (_, Some(c)) => format!("https://{c}"),
        (Role::Controller, None) => format!("https://{}", own_endpoint(control)),
        (Role::Agent, None) => format!("https://{}", listed_controller(cfg, data)?),
    })
}

/// The first controller of the list kept in `data` other than this node: where a plain node whose
/// `node.json` names no controller address goes (a controller leaves only with one,
/// [`member::act_as_controller`]). An error when the list names none.
fn listed_controller(cfg: &NodeConfig, data: &Path) -> Res<SocketAddr> {
    torngat_agent::controllers::read_list_but(data, false, Some(cfg.name.as_str()))
        .first()
        .copied()
        .ok_or_else(|| {
            "node.json: missing controller address, and no list of controllers names another \
             controller (`torngatd set-controller <host>:7443`)"
                .into()
        })
}

/// What the agent of the node of `cfg` knows of its membership of the store: on a controller,
/// its own control endpoint (`control`, dialed first); on a controller or a standby (a member
/// section), that it is a member, so that it takes its stream from the leader and dials no voter
/// for it (#144 7d-2, Q206 b).
fn follow_as_member(
    f: &mut torngat_agent::controllers::Follow,
    cfg: &NodeConfig,
    control: SocketAddr,
) -> Res<()> {
    if cfg.role == Role::Controller {
        f.own = Some(own_endpoint(control));
    }
    f.member = member::of(cfg)?.is_some();
    Ok(())
}

/// The control endpoint where this node's own controller listens, as its agent dials it:
/// loopback if it listens on all addresses.
fn own_endpoint(control: SocketAddr) -> String {
    if !control.ip().is_unspecified() {
        return control.to_string();
    }
    let lo = if control.is_ipv6() {
        "[::1]"
    } else {
        "127.0.0.1"
    };
    format!("{lo}:{}", control.port())
}

/// `torngatd set-controller`: makes `controller` (`host:port`, a control endpoint) the address
/// in this node's `node.json`, and removes its list of controllers, so that its agent dials that
/// address (after its own endpoint, on a controller) when it starts. For a node whose list names
/// no controller it can reach any more (a cluster restored elsewhere). Offline: refused while
/// `torngatd` runs on `data`. The fence is kept: a controller of another history is not below it.
/// The list goes first: a run cut between the two leaves a node that dials its old address alone
/// (as before any list), and the command can be run again; the other order could leave the new
/// address behind a list of controllers it cannot reach.
fn set_controller(data: &Path, controller: &str) -> Res<()> {
    let _running = hold_state(data)?;
    let address = offline::node_half::controller_address(controller)?;
    let mut cfg = node_config(data)?;
    forget_controllers(data)?;
    cfg.controller = Some(address);
    replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    Ok(())
}

/// Removes the node's list of controllers (`set-controller`, `member reset --controller`), the
/// removal synced. Whether there was one.
pub(crate) fn forget_controllers(data: &Path) -> Res<bool> {
    let removed = remove_if_any(&data.join(torngat_agent::controllers::LIST_FILE))?;
    if removed {
        std::fs::File::open(data)?.sync_all()?;
    }
    Ok(removed)
}

/// `torngatd host-update`: root only, whatever the subcommand.
async fn host_update(cmd: HostUpdateCmd) -> Res<()> {
    use torngat_agent::stage::{
        self, Outcome, Params,
        system::{ControllerTargets, SystemDisk},
    };
    stage::require_root()?;
    match cmd {
        HostUpdateCmd::Stage { dir, data, control } => {
            let cfg = node_config(&data)?;
            let agent_cfg = agent_config(
                &data.join("identity"),
                &cfg,
                controller_url(&cfg, &data, control)?,
            )?;
            let files = stage::bundle::load(&dir)?;
            let node = cfg.name.to_string();
            let params = Params::new(&node, time::OffsetDateTime::now_utc());
            let mut disk = SystemDisk::open()?;
            match stage::stage(&mut disk, &mut ControllerTargets(agent_cfg), files, &params).await?
            {
                Outcome::Staged(v) => println!(
                    "Staged {v}: the next boot tries it once, and the node falls back to the \
                     version it runs now if it does not come up healthy. Reboot when you are \
                     ready (systemctl reboot); this command does not."
                ),
                Outcome::AlreadyRunning(v) => {
                    println!("{v} is the version this node runs: nothing was written.")
                }
            }
        }
        HostUpdateCmd::Status => {
            print!("{}", torngat_agent::host::describe(Path::new("/")).await);
        }
        HostUpdateCmd::Cancel => {
            let v = stage::cancel(&mut SystemDisk::open()?)?;
            println!("Cancelled {v}: its boot image is removed and it will not be tried.");
        }
    }
    Ok(())
}

/// Reads `node.json` from `data`.
fn node_config(data: &Path) -> Res<NodeConfig> {
    let raw = std::fs::read(data.join("node.json"))
        .map_err(|e| format!("{}: {e} (run init or join first)", data.display()))?;
    Ok(serde_json::from_slice(&raw)?)
}

/// The node's credentials in `ident` (its certificate kept in `node.pem`), for the controller at
/// `controller_url`.
fn agent_config(
    ident: &Path,
    cfg: &NodeConfig,
    controller_url: String,
) -> Res<torngat_agent::AgentConfig> {
    let read = |p: PathBuf| std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()));
    Ok(torngat_agent::AgentConfig {
        controller_url,
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: read(ident.join("ca.pem"))?,
        cert_pem: read(ident.join("node.pem"))?,
        key: node_key::load(ident, &cfg.key)?,
        cert_path: Some(ident.join("node.pem")),
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        // Its list and fence next to `node.json`; its own endpoint is set by `run`.
        follow: Some(torngat_agent::controllers::Follow {
            node: cfg.name.to_string(),
            dir: ident.parent().unwrap_or(ident).to_path_buf(),
            own: None,
            loopback: false,
            member: false,
            speaks: torngat_agent::controllers::Speaks::THIS_RELEASE,
        }),
    })
}

/// Warns (only) when `file`, which holds a secret, can be read by its group or others.
fn warn_if_shared(file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(m) = std::fs::metadata(file)
        && m.permissions().mode() & 0o077 != 0
    {
        eprintln!(
            "warning: {} can be read by others than its owner: keep tokens readable by root only \
             (chmod 600)",
            file.display()
        );
    }
}

/// The join endpoint `torngatd renew` asks: `--controller` at `port` when given, else the host of
/// the controller address the node uses (`configured`) at `port`.
fn renew_address(flag: Option<&str>, configured: &str, port: u16) -> Res<String> {
    match flag {
        Some(host) => host_port(host, port),
        None => with_port(configured, port),
    }
}

async fn renew(
    data: PathBuf,
    token_file: PathBuf,
    flag: Option<String>,
    join_port: u16,
) -> Res<()> {
    let cfg = node_config(&data)?;
    let controller = match (&cfg.role, &cfg.controller) {
        (Role::Controller, _) => {
            return Err(
                "this node runs the controller: `torngatd run` renews its certificate \
                 itself when it starts, also once it has expired"
                    .into(),
            );
        }
        (Role::Agent, Some(c)) => c.clone(),
        (Role::Agent, None) => listed_controller(&cfg, &data)?.to_string(),
    };
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(&token_file)
            .map_err(|e| format!("{}: {e}", token_file.display()))?,
    );
    let token = torngat_pki::RenewalToken::parse(&text)
        .map_err(|_| format!("{}: not a renewal token", token_file.display()))?;
    warn_if_shared(&token_file);
    // Checked before the secret goes anywhere.
    if token.node() != &cfg.name {
        return Err(format!(
            "the token is for node {}, this node is {}",
            token.node(),
            cfg.name
        )
        .into());
    }
    let join_addr = renew_address(flag.as_deref(), &controller, join_port)?;
    let ident = data.join("identity");
    let agent_cfg = agent_config(&ident, &cfg, format!("https://{controller}"))?;
    let renewed = torngat_agent::join::renew_with_token(&join_addr, &agent_cfg, &token)
        .await
        .map_err(|e| match e {
            torngat_agent::join::JoinError::Refused(m) => format!("renewal refused: {m}"),
            e => e.to_string(),
        })?;
    if renewed.written {
        println!(
            "Certificate of {} renewed, valid until {}.",
            cfg.name, renewed.not_after
        );
    } else {
        println!(
            "{} already holds a certificate valid as long or longer: kept.",
            ident.join("node.pem").display()
        );
    }
    println!(
        "The token is used up; you can delete {}. A running torngatd uses the new certificate \
         from its next connection on (within seconds); otherwise start it.",
        token_file.display()
    );
    Ok(())
}

/// The storage drivers: LVM, and ZFS where the node has its tools, or `--fake-storage` for every
/// pool.
fn storage_drivers(fake: Option<PathBuf>, gib: u64) -> torngat_agent::storage::Builtin {
    use torngat_agent::storage::{Builtin, FileDriver};
    Builtin::new(fake.map(|dir| {
        tracing::warn!(dir = %dir.display(), "fake storage: for tests only");
        FileDriver::new(dir, gib.saturating_mul(1 << 30), true)
    }))
}

/// [`check_stored_settings`] on this controller's store, each value read with `read` (behind the
/// leader's read index in `run`: this controller may not lead).
async fn stored_settings<F, Fut>(read: F) -> Res<()>
where
    F: Fn(torngat_store::Key) -> Fut,
    Fut: std::future::Future<Output = Res<Option<torngat_store::Versioned>>>,
{
    let keys = read(torngat_apiserver::admin_keys::admin_keys_key()?).await?;
    check_admin_keys(keys.as_ref().map(|v| v.value.as_slice()))?;
    let roots = read(torngat_controller::tpm_roots::key()?).await?;
    let level = read(torngat_members::level::key()?).await?;
    check_stored_settings(
        StoredSettings {
            roots: roots.as_ref().map(|v| v.value.as_slice()),
            level: level.as_ref().map(|v| v.value.as_slice()),
        },
        "this controller's store",
    )
}

/// `torngatd run`: the node's agent (#144 step 1, S1-6). It serves the local socket the
/// controller program asks on, and starts that program (its unit, or a child process in the
/// child form, `child`: tests) while `node.json` has a member section; it acts on what the
/// controller tells the node of its membership, writing `node.json` only. It opens nothing of the
/// controller's directory. `control` is the node's own control endpoint (its list of controllers
/// names it on a controller). A change of membership restarts it, as before.
async fn run(
    data: PathBuf,
    socket: Option<PathBuf>,
    child: Option<Option<Vec<std::ffi::OsString>>>,
    control: SocketAddr,
    driver: torngat_agent::storage::Builtin,
) -> Res<()> {
    // The local socket systemd made (`torngatd.socket`), passed as standard input: taken before
    // anything is started, so that nothing the agent starts inherits it.
    let passed = torngat_local::server::take_stdin_socket()?;
    // First of all, the state directory, held until the process ends: `member reset` refuses
    // while it is, and a second daemon on the same directory does not start.
    let _running = hold_state(&data)?;
    // Then: a marker of an earlier run of the daemon in this boot says nothing about this one.
    // The agent clears it again when it starts.
    if let Err(e) = torngat_agent::ready::clear(Path::new(torngat_agent::ready::READY_FILE)) {
        tracing::error!(error = %e, "cannot remove the ready marker");
    }
    // What the node's status says of the peer transport it speaks: the agent's own (the same
    // executable as the controller program's), whether a program runs or not.
    torngat_agent::inventory::set_peer_protocol(torngat_peer::PEER_PROTOCOL);
    let cfg = node_config(&data)?;
    let ident = data.join("identity");
    // Re-assert permissions in case an older version or an operator loosened/tightened them.
    data_root(&data)?;
    private_dir(&ident)?;

    let mut agent_cfg = agent_config(&ident, &cfg, controller_url(&cfg, &data, control)?)?;
    if let Some(f) = agent_cfg.follow.as_mut() {
        follow_as_member(f, &cfg, control)?;
    }
    let instructions = member_instructions(&mut agent_cfg);
    let member = member::of(&cfg)?.map(|m| m.id);
    tracing::info!(node = %cfg.name, role = ?cfg.role, ?member, "torngatd running (agent)");
    // The membership stops first (the program stopped or restarted, its directory emptied), then
    // the socket the program asks on.
    let (stop_membership, membership_stopped) = tokio::sync::watch::channel(false);
    let (stop_serving, mut serving_stopped) = tokio::sync::watch::channel(false);
    // Whether the controller's directory or one of the other programs' is there
    // (`/var/lib/torngat-controller`, and that with `-serve`, `-platform` and `-tenant`, beside
    // `/var/lib/torngat`): a node that never was a member has none, and the agent has none made
    // for it (the wipes' units would make them). Their metadata alone: the agent opens nothing in
    // them.
    let cdata = controller_dir(&data)?;
    let leftovers = may_exist(&cdata)
        || may_exist(&agent_side::serving_dir(&cdata))
        || may_exist(&agent_side::platform_dir(&cdata))
        || may_exist(&agent_side::tenant_dir(&cdata));
    let supervised = supervisor(&data, socket, child)?;
    // What the node reports of its membership (`status.membership`), in its first registration
    // already; then as the membership loop changes it and wipes.
    let clearing = Arc::new(agent_side::Clearing::new(
        &data,
        &cfg,
        leftovers,
        supervised.is_some(),
    ));
    clearing.report();
    let (supervisor, mut membership, serving, expiry) = match supervised {
        Some((supervisor, socket)) => {
            let (local, left) = agent_side::Local::new(&data, agent_cfg.clone());
            // On a node, systemd made it (the agent has no CAP_CHOWN for its group); tests and
            // the child form bind it.
            let server = match passed {
                Some(fd) => torngat_local::server::Server::inherited(fd, &socket),
                None => torngat_local::server::Server::bind(&socket),
            }
            .map_err(|e| format!("{}: {e}", socket.path.display()))?;
            let serving = tokio::spawn(server.serve(local.clone(), async move {
                let _ = serving_stopped.wait_for(|s| *s).await;
            }));
            let ctx = agent_side::ctx(&data, &cfg, &local);
            let supervisor = Arc::new(supervisor);
            let expiry = tokio::spawn(agent_side::expire_reports(
                local.clone(),
                supervisor.clone(),
            ));
            let membership = {
                let supervisor = supervisor.clone();
                tokio::spawn(async move {
                    agent_side::membership(
                        ctx,
                        &supervisor,
                        &clearing,
                        leftovers,
                        instructions,
                        left,
                        membership_stopped,
                    )
                    .await
                })
            };
            (Some(supervisor), membership, Some(serving), Some(expiry))
        }
        None => {
            // An older base image: the node's own work goes on; nothing starts the controller's
            // unit, and no membership is acted on. Nothing serves the socket passed: closed, not
            // held, so that a client is refused at once instead of waiting.
            drop(passed);
            tracing::error!(
                "the user torngat-controller is missing (the base image's sysusers.d makes \
                 it): this node runs no controller program, and acts on no membership of the \
                 store; update the base image"
            );
            let idle = tokio::spawn(async {
                let _keep = (instructions, membership_stopped);
                std::future::pending::<Res<Option<&'static str>>>().await
            });
            (None, idle, None, None)
        }
    };
    // A task of its own: on a stop signal it is not dropped (which would kill its tools), the
    // process ends around it (`exit_now`).
    let agent = tokio::spawn(agent(agent_cfg, driver));
    let result: Res<()> = tokio::select! {
        r = agent => Err(format!("agent stopped: {r:?}").into()),
        r = &mut membership => match r {
            Ok(Ok(Some(why))) => Err(why.into()),
            Ok(Ok(None)) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(format!("membership stopped: {e}").into()),
        },
        () = stop_signal() => {
            tracing::info!("shutting down");
            Ok(())
        }
    };
    if let Err(e) = &result {
        tracing::error!(error = %e, "torngatd stopping");
    }
    // The membership ends first (a change of the program it was making is finished), then the
    // socket closes, the program of the child form stops, and the agent's running formats end.
    // The controller program's unit runs on: a restart of the agent does not stop it.
    let _ = stop_membership.send(true);
    if let Some(e) = expiry {
        e.abort();
    }
    let finished = membership.is_finished();
    if supervisor.is_none() {
        membership.abort();
    }
    let stopped = race_stop(
        async {
            let membership = (!finished && supervisor.is_some()).then_some(membership);
            membership_then_socket(membership, &stop_serving, serving).await;
            let program = async {
                match &supervisor {
                    Some(s) => s.at_agent_stop().await,
                    None => Ok(()),
                }
            };
            let (program, ()) = tokio::join!(program, Formats::process().stop());
            program.map_err(|e| e.to_string())
        },
        stop_signal(),
        STOP_LIMIT,
    )
    .await;
    exit_now(stop_result(result, stopped))
}

/// The agent's stop, in order: the membership task (`membership`, when it still runs) ends first,
/// so that a change of the program it was making (a restart, a wipe) is finished while the
/// program can still ask the agent, then the socket stops serving (`stop_serving`) and its task
/// (`serving`) ends.
async fn membership_then_socket<M, S>(
    membership: Option<tokio::task::JoinHandle<M>>,
    stop_serving: &tokio::sync::watch::Sender<bool>,
    serving: Option<tokio::task::JoinHandle<S>>,
) {
    if let Some(m) = membership {
        let _ = m.await;
    }
    let _ = stop_serving.send(true);
    if let Some(s) = serving {
        let _ = s.await;
    }
}

/// How the agent starts the controller program, and its socket: through systemd, the socket
/// ([`torngat_local::SOCKET`] by default) for the user `torngat-controller` alone (`None`
/// without that user: an older base image); in the child form (`child`: the program's listener
/// flags; tests, refused as root), as a child process of this user, with the socket beside the
/// node's directory by default; `Some(None)`: the test starts it ([`agent_side::Supervisor::External`]).
fn supervisor(
    data: &Path,
    socket: Option<PathBuf>,
    child: Option<Option<Vec<std::ffi::OsString>>>,
) -> Res<Option<(agent_side::Supervisor, torngat_local::server::Config)>> {
    let Some(listeners) = child else {
        let passwd = std::fs::read_to_string("/etc/passwd")?;
        return Ok(systemd_supervisor(&passwd, socket));
    };
    let (uid, gid) = (rustix::process::geteuid(), rustix::process::getegid());
    if uid.is_root() {
        return Err(
            "--controller-child and --controller-external are for tests: refused as root".into(),
        );
    }
    // In a directory of its own beside the node's (which holds the node's state only).
    let path = match socket {
        Some(p) => p,
        None => {
            let dir = data.with_extension("run");
            private_dir(&dir)?;
            dir.join("agent.sock")
        }
    };
    let external = listeners.is_none();
    let child = agent_side::Child::new(
        std::env::current_exe()?,
        controller_dir(data)?,
        path.clone(),
        listeners.unwrap_or_default(),
    );
    let supervisor = if external {
        agent_side::Supervisor::External(child)
    } else {
        agent_side::Supervisor::Child(child)
    };
    Ok(Some((
        supervisor,
        torngat_local::server::Config {
            path,
            group: gid.as_raw(),
            peer_uid: uid.as_raw(),
        },
    )))
}

/// [`supervisor`] through systemd, for the users of `passwd`: `None` without the controller's.
fn systemd_supervisor(
    passwd: &str,
    socket: Option<PathBuf>,
) -> Option<(agent_side::Supervisor, torngat_local::server::Config)> {
    let (uid, gid) = agent_side::user_ids(passwd, agent_side::CONTROLLER_USER)?;
    Some((
        agent_side::Supervisor::Systemd,
        torngat_local::server::Config {
            path: socket.unwrap_or_else(|| PathBuf::from(torngat_local::SOCKET)),
            group: gid,
            peer_uid: uid,
        },
    ))
}

/// The listener flags `torngatd run --controller-child` gives its controller program: those
/// given, the program's defaults for the rest.
fn child_flags(
    control: SocketAddr,
    others: [(&str, Option<SocketAddr>); 4],
) -> Vec<std::ffi::OsString> {
    let mut flags = vec!["--control".into(), control.to_string().into()];
    for (flag, addr) in others {
        if let Some(a) = addr {
            flags.extend([flag.into(), a.to_string().into()]);
        }
    }
    flags
}

/// How long a controller whose services cannot start waits before it tries again, unless the
/// cause was a read not made now ([`START_SOON`]).
const START_RETRY: Duration = Duration::from_secs(30);

/// The wait after a start that failed on a read not made now ([`read_not_made_now`]), doubled at
/// each failed start of the run, up to [`START_SOON_MAX`] (#564: the member records not read yet
/// on its replica just after a restart held a hand-over's target without services for 30 s).
const START_SOON: Duration = Duration::from_secs(1);
const START_SOON_MAX: Duration = Duration::from_secs(4);

/// Why the controller's services cannot start yet that depends on the rest of the cluster (no
/// leader known, a read behind the leader's read index): tried again, its store and peer listener
/// kept up meanwhile.
#[derive(Debug)]
struct NotYet(Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for NotYet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for NotYet {}

/// `e` as a start error to try again ([`NotYet`]).
fn not_yet(
    e: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(NotYet(e))
}

/// The cluster says that this controller's membership of the store is over ([`own_membership`]):
/// its services are not started again. Its node runs as a plain node until the controller tells it
/// to leave ([`member::act_as_controller`]).
#[derive(Debug)]
struct Ended(String);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "this controller's membership of the store is over: {}",
            self.0
        )
    }
}

impl std::error::Error for Ended {}

/// What follows a start of the controller's services that failed with an error.
#[derive(Debug, PartialEq, Eq)]
enum AfterStart {
    /// [`NotYet`]: tried again after [`start_wait`]: soon ([`START_SOON`], doubling up to
    /// [`START_SOON_MAX`]) after a read not made now or no leader known, [`START_RETRY`] after
    /// anything else.
    Retry,
    /// [`Ended`]: never tried again in this run.
    Ended,
    /// Anything else (a key or certificate file, a setting): this node's own, it ends the daemon.
    Fatal,
}

fn after_start(e: &(dyn std::error::Error + Send + Sync + 'static)) -> AfterStart {
    if e.is::<NotYet>() {
        AfterStart::Retry
    } else if e.is::<Ended>() {
        AfterStart::Ended
    } else {
        AfterStart::Fatal
    }
}

/// The start error of [`leader_known`]'s `e`. Its wait timed out: a read with no leader
/// ([`ReadError::NoLeader`](torngat_peer::read::ReadError::NoLeader)), so tried again soon
/// ([`START_SOON`]), as a quorum come back is not waited for 30 s more (#564). Anything else (Raft
/// shutting down on a storage fault) keeps its text and [`START_RETRY`].
fn leader_not_known(
    e: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    if matches!(
        e.downcast_ref::<openraft::metrics::WaitError>(),
        Some(openraft::metrics::WaitError::Timeout(..))
    ) {
        tracing::debug!(error = %e, "no leader known within the wait for one");
        return not_yet(Box::new(torngat_peer::read::ReadError::NoLeader));
    }
    not_yet(e)
}

/// How long a controller waits after `e`, a start of its services to try again
/// ([`AfterStart::Retry`]), when `tries` starts failed before it in this run: [`START_SOON`],
/// doubled per try up to [`START_SOON_MAX`], after a read not made now; [`START_RETRY`] after
/// anything else.
fn start_wait(e: &(dyn std::error::Error + Send + Sync + 'static), tries: u32) -> Duration {
    let read = e
        .downcast_ref::<NotYet>()
        .and_then(|n| n.0.downcast_ref::<torngat_peer::read::ReadError>());
    if read.is_some_and(read_not_made_now) {
        START_SOON
            .saturating_mul(2u32.saturating_pow(tries))
            .min(START_SOON_MAX)
    } else {
        START_RETRY
    }
}

/// Whether `e` says that a read behind the leader's read index could not be made now, as opposed
/// to a refusal: no leader known, a leader not of this replica's committed membership or without
/// a record here yet, this replica's member records not read yet, a leader that did not answer in
/// time, answered `UNAVAILABLE` (its gate cannot read its records now, or the transport could not
/// reach it) or answered that it no longer leads (a leader change in progress), or this replica's
/// store.
fn read_not_made_now(e: &torngat_peer::read::ReadError) -> bool {
    use torngat_peer::dial::CallError;
    use torngat_peer::read::ReadError;
    match e {
        ReadError::NoLeader | ReadError::NotVoter(_) | ReadError::Store(_) => true,
        ReadError::Call(c) => match c {
            CallError::Unavailable | CallError::Timeout(_) | CallError::NotMember(_) => true,
            // The code of the gate's refusal, the same as the transport's when it cannot reach;
            // or the answer of a member that no longer leads.
            CallError::Status { code, .. } => {
                *code == torngat_peer::auth::Refusal::Unavailable.status().code() || e.not_leader()
            }
            _ => false,
        },
        _ => false,
    }
}

type Task<T> = tokio::task::JoinHandle<T>;

/// The stop signals (SIGTERM, SIGINT) of a controller's `run`, counted by one listener made at the
/// start of the run: a signal that comes while the run passes from one stage to the next
/// (starting, waiting to start again, serving, stopping) is counted, never lost as it could be by
/// a listener made for each stage.
struct Stops(tokio::sync::watch::Receiver<u32>);

impl Stops {
    fn listen() -> Self {
        use tokio::signal::unix::{Signal, SignalKind, signal};
        let caught = |kind: SignalKind| {
            signal(kind)
                .map_err(|e| tracing::warn!(error = %e, "cannot catch a stop signal"))
                .ok()
        };
        let (mut term, mut int) = (
            caught(SignalKind::terminate()),
            caught(SignalKind::interrupt()),
        );
        async fn recv(s: &mut Option<Signal>) {
            if let Some(s) = s
                && s.recv().await.is_some()
            {
                return;
            }
            std::future::pending::<()>().await;
        }
        let (count, counted) = tokio::sync::watch::channel(0u32);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = recv(&mut term) => {}
                    () = recv(&mut int) => {}
                }
                count.send_modify(|n| *n = n.saturating_add(1));
            }
        });
        Self(counted)
    }

    /// The stop signals counted so far.
    fn count(&self) -> u32 {
        *self.0.borrow()
    }

    /// Once `n` stop signals have come since the run started.
    async fn reached(&self, n: u32) {
        if self.0.clone().wait_for(|c| *c >= n).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// How the run of a controller came to its stop sequence.
struct Stop {
    result: Res<()>,
    /// A stop signal had come when it was built (whatever ended the run first): the stop sequence
    /// is then cut short by a second one, otherwise by the first.
    by_signal: bool,
}

impl Stop {
    /// The stop with `result`, a signal's if `stops` counted one by now.
    fn new(result: Res<()>, stops: &Stops) -> Self {
        Self {
            result,
            by_signal: stops.count() >= 1,
        }
    }
}

/// What ends a controller's run at any stage: a stop signal, its answer `left` to a controller
/// recovered alone, its report to the agent, the renewal of its peer certificate or its store
/// stopping.
struct Ending<'a> {
    stops: &'a Stops,
    reporter: &'a mut Task<()>,
    leave: &'a mut Task<Res<&'static str>>,
    lineage: &'a mut Task<Res<&'static str>>,
    peer_renewer: &'a mut Task<()>,
    store: &'a torngat_store::Store,
}

impl Ending<'_> {
    /// Waits until one of them ends the run. Called again only by a stage that took over from one
    /// whose wait it cut short (a task is never polled again once it ended).
    async fn any(&mut self) -> Stop {
        let result = tokio::select! {
            () = self.stops.reached(1) => {
                tracing::info!("shutting down");
                Ok(())
            }
            r = &mut *self.leave => left(r),
            // The recovery of its store was refused: `recover.json` phase `void` is written, and
            // the next run starts only what a controller that stood down runs.
            r = &mut *self.lineage => left(r),
            r = &mut *self.reporter => Err(format!("report to the agent stopped: {r:?}").into()),
            r = &mut *self.peer_renewer =>
                Err(format!("peer certificate renewal stopped: {r:?}").into()),
            // Raft stopped on this replica by a fault (a storage error, a snapshot it refused): the
            // store answers nothing any more, so the daemon stops as it does for any other
            // component, with a failure status, and systemd starts it again.
            e = self.store.fatal() => Err(format!("store stopped by a fault: {e}").into()),
        };
        Stop::new(result, self.stops)
    }
}

/// `run` on a controller (the first one, or a voter: `node.json`'s role is the controller's). The
/// node's own agent first, and what the controller tells this node of its membership (a voter
/// leaves only when its membership ends: [`member::follow_as_controller`]); then its store and peer
/// listener, kept up for the whole run; then the controller's services, tried again (after
/// [`start_wait`]) while they cannot start for a reason of the cluster's ([`NotYet`]: no leader
/// known, a read behind the leader's read index cannot be made): meanwhile the node runs as a plain
/// node, takes its leave, and its store keeps taking part in Raft. When the cluster says that its
/// membership is over ([`Ended`]) they are not tried again. Any other start error ends the daemon.
/// Once they run, a component that stops ends the daemon, as before (systemd starts it again).
async fn run_controller(
    data: PathBuf,
    node: Name,
    m: member::MemberConfig,
    agent: Arc<program::Agent>,
    reports: program::Reports,
    seam: seam_sockets::SeamAt,
) -> Res<()> {
    // First: every stop signal from here on is counted.
    let stops = Stops::listen();
    // This run of the controller program, as its seam's servers name it (#144 S2-6b, Q519 a):
    // the same for every start of its services in this run.
    let program = torngat_seam::server::Program::new(torngat_seam::Mode::Services);
    // Who answers the customers' calls that another controller passes on: nobody until this one's
    // services run.
    let passed_on = torngat_seam::passed_on::Desk::default();
    let seam = (&seam, program, &passed_on);
    let started = tokio::time::Instant::now();
    let timing = meeting::Timing::DEFAULT;
    let guard = meeting::Guard::new(started, timing);
    let (left_tx, left_rx) = tokio::sync::watch::channel(false);
    // Its report to the agent, with the leave guard's word: the agent acts on the instructions
    // that end this membership only when it allows them.
    let mut reporter = tokio::spawn(program::report(
        agent.clone(),
        reports.clone(),
        program::LeaveGuard {
            guard: guard.clone(),
            id: m.id,
            votes: true,
            data: data.clone(),
        },
    ));
    let mut leave = tokio::spawn(answered_left(left_rx));
    let (opened, issuer, member_key, peer_cert, peer_until) =
        match open_member(&data, &m, &node).await {
            Ok(o) => o,
            Err(e) => {
                exit_now(stop_after_open_failure(e, &stops, Formats::process(), STOP_LIMIT).await)
            }
        };
    let store = opened.wired.store.clone();
    // The meeting rule (#234): its replica's leaders watched for the leave guard and for its
    // answer to a controller recovered alone, and the recovery record followed.
    let watch = guard.follow(opened.wired.clone());
    let leaves = meeting::Leave::Agent {
        agent: agent.clone(),
        reports: reports.clone(),
        id: m.id,
        data: data.clone(),
    };
    // Which leader it follows, for a member with none that asks (#141).
    let naming = meeting::naming(watch.clone());
    let meeting = meeting::OldVoter::with(watch, leaves, timing, left_tx).meeting();
    let (first_round, first_done) = tokio::sync::oneshot::channel();
    let mut lineage = tokio::spawn(meeting::lineage(
        opened.wired.clone(),
        data.clone(),
        opened.m.clone(),
        timing,
        first_round,
    ));
    // Its peer listener as soon as its store is open, before anything waits for a leader (a voter
    // that waited before it listened could keep the others from electing one), and the renewal of
    // its peer certificate: both for the whole run, so that a voter whose services wait to start
    // never drops out of Raft.
    let (stop_peer, peer_stopped) = tokio::sync::watch::channel(false);
    // It holds the CA: as the leader, it renews the other members' peer certificates on their
    // peer connections, for their pinned keys. And it holds the keys a leader needs: as the leader,
    // once its services run (`desk`), it gives them to a controller member that does not vote yet,
    // on that member's peer connection (#144, S1-4).
    let signer = torngat_controller::member_certs::renewal_signer(store.clone(), opened.ca.clone());
    // And, as the leader, it issues a member that does not run the controller's services the
    // certificate of its API listeners, on that member's peer connection (#144 8c).
    let api_signer = torngat_controller::member_certs::api_signer(store.clone(), opened.ca.clone());
    let desk = torngat_controller::controller_keys::Desk::default();
    let giver = desk.giver();
    let customers = seam_sockets::answers_passed_on(passed_on.clone());
    let peer = {
        let (w, own) = (opened.wired.clone(), opened.wired.clone());
        tokio::spawn(member::listen(
            move || {
                // A voter's listener: it also takes a former member's address, whose calls its
                // gate refuses as removed (Q10-2 a′).
                w.controller_listener()
                    .with_meeting(meeting.clone())
                    .with_leader(naming.clone())
                    .with_renewal(signer.clone())
                    .with_keys(giver.clone())
                    .with_api_certificates(api_signer.clone())
                    .with_customers(customers.clone())
            },
            move || own.own().map(|m| m.address),
            peer_stopped,
        ))
    };
    let mut peer_renewer = tokio::spawn(member::renew(
        issuer, member_key, peer_cert, peer_until, None,
    ));
    let mut ending = Ending {
        stops: &stops,
        reporter: &mut reporter,
        leave: &mut leave,
        lineage: &mut lineage,
        peer_renewer: &mut peer_renewer,
        store: &store,
    };
    // A forced controller asks the controllers its recovery replaced once before it serves any
    // node (bounded): one that must stand down does so before it serves.
    let mut first = after_first_round(first_done, timing.first_round, ending.any()).await;
    // The starts that failed so far ([`start_wait`]), and the cause of the last one (its log).
    let mut tries = 0u32;
    let mut last_cause: Option<String> = None;
    let (stop, services) = loop {
        if let Some(s) = first.take() {
            break (s, None);
        }
        let started = tokio::select! {
            r = start_services(&data, &node, (&agent, &reports), &opened, &desk, seam) => r,
            s = ending.any() => break (s, None),
        };
        let e = match started {
            Ok(mut services) => {
                let stop = services.serve(&mut ending).await;
                break (stop, Some(services));
            }
            Err(e) => e,
        };
        match after_start(&*e) {
            AfterStart::Fatal => break (Stop::new(Err(e), &stops), None),
            AfterStart::Retry => {
                let wait = start_wait(&*e, tries);
                tries = tries.saturating_add(1);
                // At error the first time a cause is seen, at warn while it repeats (a read not
                // made now is tried again every few seconds).
                let cause = e.to_string();
                let msg = "the controller's services cannot start: this node runs as a plain \
                    node, and takes its leave, until they can (tried again; its store keeps \
                    taking part in Raft)";
                if last_cause.as_ref() == Some(&cause) {
                    tracing::warn!(error = %cause, retry_in = ?wait, "{msg}");
                } else {
                    tracing::error!(error = %cause, retry_in = ?wait, "{msg}");
                }
                last_cause = Some(cause);
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    s = ending.any() => break (s, None),
                }
            }
            AfterStart::Ended => {
                tracing::error!(error = %e,
                    "the controller's services are not started again: this node runs as a plain \
                     node until the controller tells it to leave, then restarts as one and removes \
                     its store and the keys it holds. If it is never told (its node record was \
                     deleted), it keeps the cluster CA's key and the platform key: stop torngatd and \
                     run `torngatd member reset` on it, or wipe the node");
                break (ending.any().await, None);
            }
        }
    };
    if let Err(e) = &stop.result {
        tracing::error!(error = %e, "torngatd stopping");
    }
    // The seam's servers first (`CALL_WITHIN` for the calls and writes in progress; the store
    // must outlive them), then the peer listener. What clients and nodes reach closed before: the
    // serving program's unit stops first, so that nodes that try again meanwhile are refused by
    // the kernel at once, instead of being served by a controller whose store is stopping. The
    // store last.
    let stopping = async {
        if let Some(services) = services {
            services.stop().await;
        }
        let _ = stop_peer.send(true);
        let _ = peer.await;
        store.shutdown().await
    };
    let second = stops.reached(if stop.by_signal { 2 } else { 1 });
    let stopped = race_stop(stopping, second, STOP_LIMIT).await;
    exit_now(stop_result(stop.result, stopped))
}

/// Once this controller answered `left` to a controller recovered alone (`left`, its node's leave
/// written by the agent first): why its run ends. The agent then stops the program and empties its
/// directory.
async fn answered_left(mut left: tokio::sync::watch::Receiver<bool>) -> Res<&'static str> {
    if left.wait_for(|l| *l).await.is_err() {
        std::future::pending::<()>().await;
    }
    Ok("this controller's membership of the store ended: a controller recovered alone replaced it")
}

/// Waits, before a controller's services start, for the meeting rule's first round (`first`, at
/// most `bound`), or for the run's `ending`, which is taken first when both are there: `Some`
/// when the run ends. A first round that ends untold (`first` dropped: the controller stood down,
/// or its round failed for good) waits for the ending that follows, so the services never start
/// after it.
async fn after_first_round<S>(
    first: tokio::sync::oneshot::Receiver<()>,
    bound: Duration,
    ending: impl std::future::Future<Output = S>,
) -> Option<S> {
    tokio::pin!(ending);
    tokio::select! {
        biased;
        s = &mut ending => Some(s),
        r = tokio::time::timeout(bound, first) => match r {
            Ok(Err(_)) => Some(ending.await),
            Ok(Ok(())) | Err(_) => None,
        },
    }
}

/// What the controller tells the node's agent of its membership (`agent_cfg.member`), kept from
/// now on: the last instruction, changed only when another comes.
fn member_instructions(
    agent_cfg: &mut torngat_agent::AgentConfig,
) -> tokio::sync::watch::Receiver<Option<Vec<u8>>> {
    let (told, instructions) = tokio::sync::watch::channel(None::<Vec<u8>>);
    agent_cfg.member = Some(Arc::new(move |json| {
        told.send_if_modified(|v| {
            let changed = *v != json;
            *v = json;
            changed
        });
    }));
    instructions
}

/// The controller program on a controller that stood down (`recover.json` phase `void`, #234
/// 10c): its store's recovery was refused by `leader`, the leader of the controllers it replaced.
/// It opens no store and starts no peer listener and no API: only its report to the agent (with no
/// replica its leave guard has no evidence and allows no leave since #144 S1-6b, Q6 a: it keeps
/// its directory until `torngatd member reset`), and a
/// control endpoint at `control` that refuses every call as a controller that does not lead,
/// naming `leader`: nodes go back to the old side at their next round. Its store stays as it is
/// until `torngatd member reset`. Ends as a controller's run does.
async fn run_void(
    data: PathBuf,
    id: torngat_store::NodeId,
    agent: Arc<program::Agent>,
    reports: program::Reports,
    control: SocketAddr,
    leader: meeting::Pointed,
) -> Res<()> {
    let stops = Stops::listen();
    let guard = meeting::Guard::new(tokio::time::Instant::now(), meeting::Timing::DEFAULT);
    let mut reporter = tokio::spawn(program::report(
        agent,
        reports,
        program::LeaveGuard {
            guard,
            id,
            votes: true,
            data: data.clone(),
        },
    ));
    tracing::error!(leader = leader.id, node = %leader.node, control = ?leader.control,
        "this controller stood down: its store's recovery was refused by the leader of the \
         controllers it replaced. It serves no store and no API, and sends nodes to that leader. \
         Reset it (`torngatd member reset`) and give it the role again on that cluster");
    let endpoint = async {
        let pki = data.join("pki");
        let ca = Arc::new(Ca::load(&pki)?);
        let now = time::OffsetDateTime::now_utc();
        // No store, so no handle: the operation's function, with the CA it loaded.
        let asker = {
            let ca = ca.clone();
            certs::Asker::new(
                ca.cert_der().to_vec(),
                Arc::new(move |role, csr| {
                    let at = time::OffsetDateTime::now_utc();
                    let r = torngat_controller::signing::server_certificate(&ca, role, &csr, at);
                    Box::pin(async move { r })
                }),
            )
        };
        certs::finish(&pki, ServerRole::Controller, &asker, now).await?;
        let cert =
            certs::ServerCert::load_or_issue(&pki, ServerRole::Controller, &asker, now).await?;
        let tls = torngat_controller::TlsConfig {
            cert: cert.slot()?,
            client_ca_pem: ca.cert_pem().as_bytes().to_vec(),
        };
        let l = torngat_controller::tls::listen(control, torngat_controller::CONTROL_BACKLOG)?;
        Res::Ok((l, tls))
    };
    let (listener, tls) = match endpoint.await {
        Ok(e) => e,
        Err(e) => {
            exit_now(stop_after_open_failure(e, &stops, Formats::process(), STOP_LIMIT).await)
        }
    };
    let known = torngat_controller::leader::Known {
        id: leader.id,
        node: Some(leader.node),
        control: leader.control,
        api: None,
        join: None,
    };
    let (stop_server, stop) = torngat_controller::Stop::new();
    let mut server = tokio::spawn(torngat_controller::serve_pointing(
        known, listener, tls, stop,
    ));
    let result: Res<()> = tokio::select! {
        () = stops.reached(1) => {
            tracing::info!("shutting down");
            Ok(())
        }
        r = &mut reporter => Err(format!("report to the agent stopped: {r:?}").into()),
        r = &mut server => Err(format!("control endpoint stopped: {r:?}").into()),
    };
    let stop = Stop::new(result, &stops);
    let stopping = async {
        let _ = stop_server.send(true);
        if !server.is_finished() {
            let _ = server.await;
        }
        Ok::<(), String>(())
    };
    let second = stops.reached(if stop.by_signal { 2 } else { 1 });
    exit_now(stop_result(
        stop.result,
        race_stop(stopping, second, STOP_LIMIT).await,
    ))
}

/// The stop of a controller's run whose store cannot be opened (`e`, why): running `formats` end
/// first, as in the run's usual stop, and none starts any more (#144 step 1, S1-6: the agent runs
/// them, in its own process; the controller program has none, and this wait ends at once there).
/// The wait is cut short as that stop's is: by a second stop signal after one, else by the first,
/// or after `limit`.
async fn stop_after_open_failure(
    e: Box<dyn std::error::Error + Send + Sync>,
    stops: &Stops,
    formats: &Formats,
    limit: Duration,
) -> Res<()> {
    let stop = Stop::new(Err(e), stops);
    let formats = async {
        formats.stop().await;
        Ok::<(), String>(())
    };
    let second = stops.reached(if stop.by_signal { 2 } else { 1 });
    stop_result(stop.result, race_stop(formats, second, limit).await)
}

/// What a controller opens once for its whole run: its store on the peer transport.
struct Opened {
    ca: Arc<Ca>,
    m: member::MemberConfig,
    uid: torngat_store::ClusterUid,
    wired: Arc<torngat_peer::Wired>,
}

/// Opens this controller's store on the peer transport, which it takes part in once its record has
/// a peer address (a store of another cluster never starts Raft), with its peer certificate (for
/// its member key, [`member_key`]), and what renews that certificate.
async fn open_member(
    data: &Path,
    m: &member::MemberConfig,
    node: &Name,
) -> Res<(
    Opened,
    member::Issuer,
    member_key::MemberKey,
    Arc<torngat_pki::PeerCert>,
    time::OffsetDateTime,
)> {
    let pki = data.join("pki");
    private_dir(&pki)?;
    let ca = Arc::new(Ca::load(&pki)?);
    let m = m.clone();
    let uid = member::check_cluster(data, &m)?;
    let issuer = member::Issuer::Ca(ca.clone(), node.clone());
    let key = member_key::MemberKey::load(data, m.id)?;
    let (peer_cert, peer_until) = member::peer_cert(&issuer, &key).await?;
    let wired = Arc::new(
        torngat_peer::Wired::open(
            &member::store_dir(data),
            m.id,
            uid,
            ca.cert_der(),
            peer_cert.clone(),
            torngat_store::default_config(),
        )
        .await?,
    );
    Ok((
        Opened { ca, m, uid, wired },
        issuer,
        key,
        peer_cert,
        peer_until,
    ))
}

/// What the end of a controller node's membership gives to `exit_now`: a restart as a plain node
/// (its role and section were written away first), or the follower's own failure.
fn left(r: Result<Res<&'static str>, tokio::task::JoinError>) -> Res<()> {
    match r {
        Ok(Ok(why)) => Err(why.into()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("membership stopped: {e}").into()),
    }
}

/// One read of this replica behind the leader's read index: a linearizable read on any member,
/// the leader or not.
async fn linearized(
    wired: &torngat_peer::Wired,
) -> Result<torngat_store::Linearized, torngat_peer::read::ReadError> {
    let deadline = tokio::time::Instant::now() + torngat_store::READ_TIMEOUT;
    torngat_peer::read::ReadIndexClient::new(wired.dialer.clone(), wired.store.clone())
        .read(deadline)
        .await
}

/// Reads `key` on this replica behind the leader's read index ([`linearized`]).
async fn read_now(
    wired: &torngat_peer::Wired,
    key: &torngat_store::Key,
) -> Res<Option<torngat_store::Versioned>> {
    Ok(linearized(wired).await?.get(key)?)
}

/// Whether the cluster says that member `id`'s membership is over ([`membership_at_start`]),
/// from the member records read on this replica behind the leader's read index.
async fn own_membership(wired: &torngat_peer::Wired, id: torngat_store::NodeId) -> Res<()> {
    let read = match linearized(wired).await {
        Ok(r) => Ok(torngat_members::Members::from_rows(
            r.read_prefixes(&[torngat_members::raft_prefix()?])?.0,
        )),
        Err(e) => Err(e),
    };
    membership_at_start(read, id)
}

/// What the members `read` (or why they could not be read) make of member `id`'s start: only
/// definitive evidence ends the run ([`Ended`]): the leader refusing this member as removed there,
/// or the records saying so ([`membership_ended`]). Anything else that keeps it from telling,
/// another refusal, a read not made now, a record that cannot be read, is tried again
/// ([`NotYet`]), never started on.
fn membership_at_start(
    read: Result<torngat_members::Members, torngat_peer::read::ReadError>,
    id: torngat_store::NodeId,
) -> Res<()> {
    let members = match read {
        Ok(m) => m,
        Err(e) if e.removed() => {
            return Err(Box::new(Ended(format!(
                "the leader refuses it as a removed member: {e}"
            ))));
        }
        Err(e) => return Err(not_yet(e.into())),
    };
    match membership_ended(&members, id) {
        Ok(Some(why)) => Err(Box::new(Ended(why.into()))),
        Ok(None) => Ok(()),
        Err(why) => Err(not_yet(why.into())),
    }
}

/// Whether `members` say that member `id`'s membership is over: `Some` when its record is
/// `removed` (a removed record never comes back), or when it has none (every member has its
/// record, written before the id counter passed its id, and no record is ever deleted); `None`
/// when its record is current. The first controller's id decides nothing. An error, why it
/// cannot be told, when its record or the counter cannot be read, or the counter is missing: a
/// store without it was made before the records were kept, which this version does not support
/// (fail closed: tried again, the services never started on it).
fn membership_ended(
    members: &torngat_members::Members,
    id: torngat_store::NodeId,
) -> Result<Option<&'static str>, &'static str> {
    use torngat_api::node::MemberState;
    if members.unreadable().any(|u| u == id) {
        return Err("this controller's member record cannot be read");
    }
    let own = members.records().find(|(i, _)| *i == id).map(|(_, r)| r);
    // A record removed decides alone, whatever the counter.
    if own.is_some_and(|r| r.state == MemberState::Removed) {
        return Ok(Some("its member record is removed"));
    }
    if members.counter().is_err() {
        return Err("the member id counter is missing or cannot be read");
    }
    Ok(own
        .is_none()
        .then_some("the store has no member record of it"))
}

/// Waits (at most 30 s) until `store` knows a leader, itself or another voter. (`leading`, for the
/// commands that need this store to lead alone, stays as it is.)
async fn leader_known(store: &torngat_store::Store) -> Res<()> {
    store
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .metrics(|m| m.current_leader.is_some(), "a leader known")
        .await?;
    Ok(())
}

/// The platform key a controller loads at start, from the store's record (`record`, read behind
/// the leader's read index) and its file at `path`. With a record, the file must hold that key.
/// Without one, only a controller that is the single voter of its store (`only_voter`: a cluster
/// set up before it kept the record) makes it (`None`: make it, as `init` does); a controller of a
/// store with several voters refuses: a voter that was given the keys never makes one, and a
/// cluster with several voters always records it (a controller member is given the key the store
/// records, or none).
fn platform_key_at_start(
    record: Option<&torngat_controller::volume_keys::PlatformKeyRecord>,
    path: &Path,
    only_voter: bool,
) -> Res<Option<torngat_keys::PlatformKey>> {
    let file =
        torngat_keys::PlatformKey::load(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match (record, file) {
        (Some(r), Some(k)) if k.id() == r.id => Ok(Some(k)),
        (Some(_), Some(_)) => {
            Err(format!("{}: not the platform key the store records", path.display()).into())
        }
        (Some(_), None) => Err(format!(
            "{} is missing: without it no volume can be opened",
            path.display()
        )
        .into()),
        (None, _) if only_voter => Ok(None),
        (None, _) => Err(
            "the store records no platform key: only the single voter of a store makes one".into(),
        ),
    }
}

/// The controller program's part of a controller's services, running ([`start_services`]).
struct Services {
    /// The re-signing of its node's certificate, with the CA (#144 S2-6a).
    own_node: Task<()>,
    /// Keeps the store's members as their records say.
    members: Task<()>,
    /// The controller's own loop.
    own_loop: Task<()>,
    /// What follows the serving program's word ([`follow_serving`]): it holds the desk of the
    /// keys open.
    follower: Task<()>,
    /// The seam's servers (#144 S2-6d), stopped before the peer listener and the store.
    seam: seam_sockets::SeamTasks,
    /// While it is held, the customers' calls that other controllers pass on are answered.
    passed_on: Option<torngat_seam::passed_on::Open>,
}

impl Services {
    /// Runs until one of them stops (never keep running half-alive) or `ending` ends the run.
    async fn serve(&mut self, ending: &mut Ending<'_>) -> Stop {
        let result = tokio::select! {
            r = &mut self.own_node =>
                Err(format!("node certificate renewal stopped: {r:?}").into()),
            r = &mut self.members =>
                Err(format!("membership reconciler stopped: {r:?}").into()),
            r = &mut self.own_loop =>
                Err(format!("the controller's own loop stopped: {r:?}").into()),
            r = &mut self.follower =>
                Err(format!("following the serving program stopped: {r:?}").into()),
            r = &mut self.seam.serving =>
                Err(format!("seam server (serving) stopped: {r:?}").into()),
            r = &mut self.seam.scheduling =>
                Err(format!("seam server (scheduling) stopped: {r:?}").into()),
            r = &mut self.seam.platform =>
                Err(format!("seam server (operators) stopped: {r:?}").into()),
            r = ended(&mut self.seam.tenant) =>
                Err(format!("seam server (customers) stopped: {r:?}").into()),
            s = ending.any() => return s,
        };
        Stop::new(result, ending.stops)
    }

    /// Closes the desks of the customers' calls passed on and of the keys a leader needs, then the
    /// seam's servers, with `CALL_WITHIN` for the calls of both ([`seam_sockets::SeamTasks::stop`],
    /// [`torngat_seam::passed_on::Open::close`]). The serving program's listeners closed before: its
    /// unit stops first.
    async fn stop(self) {
        // Closed here; the calls running end beside the seam's own.
        let passed_on = self.passed_on.map(|open| tokio::spawn(open.close()));
        self.follower.abort();
        if !self.follower.is_finished() {
            let _ = self.follower.await;
        }
        self.seam.stop().await;
        if let Some(ended) = passed_on {
            let _ = ended.await;
        }
    }
}

/// Once `server` ended; never without one.
async fn ended(server: &mut Option<seam_sockets::Served>) -> impl std::fmt::Debug {
    match server {
        Some(s) => s.await,
        None => std::future::pending().await,
    }
}

/// Each member's node and peer address, from the member records `wired`'s replica applied (the
/// peer transport's roster): what names the leader, to the API and in a seam view.
pub(crate) fn roster_records(wired: &torngat_peer::Wired) -> torngat_members::leader::Records {
    let roster = wired.roster.clone();
    Arc::new(move |id| {
        use torngat_peer::Roster as _;
        let members = roster.members()?;
        let m = members.iter().find(|m| m.id == id && !m.removed)?;
        Some((m.node.clone(), m.address))
    })
}

/// Starts what the controller program runs of a controller's services on the store `o` opened
/// (#144 S2-6e): the keys' side ([`start_keys_side`]: the store's checks, the platform key, the
/// controller, its node's certificate), then its sockets, bound only once that passed (no
/// socket while a start waits), then its tasks ([`KeysSide::run`]) and the seam's servers. What
/// clients and nodes reach is the serving program's ([`serve`]), which connects to the sockets.
/// An error is why they could not start, and nothing is left running.
async fn start_services(
    data: &Path,
    node: &Name,
    (agent, reports): (&Arc<program::Agent>, &program::Reports),
    o: &Opened,
    desk: &torngat_controller::controller_keys::Desk,
    (seam_at, program, passed_on): (
        &seam_sockets::SeamAt,
        torngat_seam::server::Program,
        &torngat_seam::passed_on::Desk,
    ),
) -> Res<Services> {
    let keys = start_keys_side(data, node, agent, o).await?;
    let answers = torngat_seam::passed_on::Answers::new(&keys.seam.tenant)?;
    let seam = keys.seam(seam_at, program)?;
    // Taken before the servers serve: no word of the serving program is missed.
    let serves = seam.serving.0.serving();
    let customers = seam.tenant.as_ref().map(|(server, _)| server.serving());
    // Without its socket: a word that never comes.
    let customers = customers.unwrap_or_else(|| tokio::sync::watch::channel(false).1);
    let waits = (program::CUSTOMERS_AWAY_AFTER, program::CUSTOMERS_BACK_AFTER);
    tokio::spawn(program::follow_customers(customers, reports.clone(), waits));
    let mut services = keys.run(serves, desk, reports, data, seam.serve());
    services.passed_on = Some(passed_on.open(answers));
    tracing::info!(node = %node, member = o.m.id, "torngatd running (controller)");
    Ok(services)
}

/// The keys' side of the controller's services, made by [`start_keys_side`]: what holds the
/// store, the CA and the platform key. Its tasks start with [`KeysSide::run`].
struct KeysSide {
    ctl: torngat_controller::Controller,
    /// The re-signing of its node's certificate, with the CA and the store.
    own_node: own_certs::OwnNode,
    wired: Arc<torngat_peer::Wired>,
    /// What the seam's servers serve ([`KeysSide::seam`]).
    seam: SeamHandles,
}

/// What the controller program's seam servers serve (#144 S2-6d): on the serving socket, the
/// controller's own handle (its operations that sign and `Volume.Key`, with one table of open TPM
/// challenges) with this node; on the scheduling socket, the scheduling code's handle; on the
/// operators' program's, the first of these under that caller's lists, without `Volume.Key` and with
/// the backup ([`torngat_seam::Seam::for_operators`]); on the customers' program's, without either
/// ([`torngat_seam::Seam::for_customers`]); and beside each, the peer
/// transport's read index, the member records, the cluster's uid and the CA's certificate. The
/// serving socket carries the boot attestation's `relay`, the one the controller was given. What the
/// scheduling program says of its scheduler is given out on the operators' socket ([`KeysSide::seam`]).
struct SeamHandles {
    serving: torngat_seam::Seam,
    scheduling: torngat_seam::Seam,
    platform: torngat_seam::Seam,
    tenant: torngat_seam::Seam,
    source: Arc<dyn torngat_members::leader::ReadIndexed>,
    records: torngat_members::leader::Records,
    cluster: torngat_store::ClusterUid,
    ca_pem: String,
    relay: torngat_seam::relay::RelayOverSeam,
}

/// The keys' side of [`start_services`] on the store `o` opened: checks that the store may serve
/// (initialized, a leader known, this membership current, its settings and node identities
/// readable), loads the platform key, makes the controller and the seam's handles, and re-signs
/// its node's certificate once (#144 S2-6a). It starts no task: [`KeysSide::run`] does.
async fn start_keys_side(
    data: &Path,
    node: &Name,
    agent: &Arc<program::Agent>,
    o: &Opened,
) -> Res<KeysSide> {
    let Opened { ca, m, uid, wired } = o;
    let store = wired.store.clone();
    if !store.raft().is_initialized().await? {
        return Err(
            "the store is not initialized: this is not a controller that was set up".into(),
        );
    }
    leader_known(&store).await.map_err(leader_not_known)?;
    own_membership(wired, m.id).await?;
    // The administrator keys, the TPM vendor roots and the cluster level are read from the store
    // from here on: on this replica, behind the leader's read index (this controller may not lead).
    stored_settings(|k| {
        let wired = wired.clone();
        async move { read_now(&wired, &k).await.map_err(not_yet) }
    })
    .await?;
    // And its node identities (#181): read the same way.
    let identities = linearized(wired)
        .await
        .map_err(|e| not_yet(e.into()))?
        .read_prefixes(&[torngat_controller::keys::node_identities()?])?
        .0;
    check_node_uids(
        identities.iter().map(|(_, v)| v.value.as_slice()),
        "this controller's store",
    )?;
    let record = read_now(wired, &torngat_controller::keys::platform_key()?)
        .await
        .map_err(not_yet)?
        .map(|v| {
            serde_json::from_slice::<torngat_controller::volume_keys::PlatformKeyRecord>(&v.value)
        })
        .transpose()?;
    private_dir(&data.join("keys"))?;
    let only_voter = store.membership().voters == std::collections::BTreeSet::from([m.id]);
    let platform_key =
        match platform_key_at_start(record.as_ref(), &platform_key_path(data), only_voter)? {
            Some(k) => Arc::new(k),
            // The single voter of a cluster that never had one: made, as `init` does.
            None => Arc::new(load_platform_key(&store, data).await?),
        };
    // Its boot attestations reach the nodes through the serving program, on the serving socket.
    let relay = torngat_seam::relay::RelayOverSeam::default();
    let ctl = torngat_controller::Controller::new(store.clone(), platform_key.clone())
        .with_ca(ca.clone())
        .with_cluster(*uid)
        .with_boot_relay(Arc::new(relay.clone()));
    let backups = Arc::new(backup::Backups {
        store: store.clone(),
        platform_key,
        data: data.to_path_buf(),
        name: node.clone(),
        cluster: *uid,
    });
    let seam = SeamHandles {
        serving: ctl.seam.clone().with_node(node.clone()),
        platform: ctl
            .seam
            .clone()
            .with_node(node.clone())
            .with_backup_operations(backups)
            .for_operators(),
        tenant: ctl.seam.clone().with_node(node.clone()).for_customers(),
        scheduling: ctl.scheduling_seam(),
        source: Arc::new(torngat_peer::read::ReadIndexClient::new(
            wired.dialer.clone(),
            store.clone(),
        )),
        records: roster_records(wired),
        cluster: *uid,
        ca_pem: ca.cert_pem().to_owned(),
        relay,
    };
    // Its node's certificate, re-signed by this program with the CA, apart from the server
    // certificates' renewer (#144 S2-6a).
    let own_node = own_certs::OwnNode {
        ca: ca.clone(),
        store: store.clone(),
        node: node.clone(),
        node_certs: own_certs::NodeCerts::Agent(agent.clone()),
    };
    // The API and the other nodes need not wait for this one: tried again at the next check. A
    // renewed `node.pem` is taken by the agent under its own rule, and read before it connects
    // (`cert_path`).
    if let Err(e) = own_node.node(time::OffsetDateTime::now_utc()).await {
        tracing::error!(error = %e, "cannot renew this node's certificate");
    }
    Ok(KeysSide {
        ctl,
        own_node,
        wired: wired.clone(),
        seam,
    })
}

impl KeysSide {
    /// Starts its tasks: the re-signing of its node's certificate, the protocol's level, the
    /// membership reconciler, the controller's own loop, and what follows the serving program's
    /// word (`serves`: [`follow_serving`]); beside `seam`, the servers it asks on.
    fn run(
        self,
        serves: tokio::sync::watch::Receiver<bool>,
        desk: &torngat_controller::controller_keys::Desk,
        reports: &program::Reports,
        data: &Path,
        seam: seam_sockets::SeamTasks,
    ) -> Services {
        let Self {
            ctl,
            own_node,
            wired,
            seam: _,
        } = self;
        // The peer protocol's active number follows the cluster level (from the lowest number this
        // member accepts, which `Wired::open` set before Raft started).
        tokio::spawn(member::follow_level(
            wired.store.clone(),
            wired.dialer.protocol().clone(),
            member::LEVEL_EVERY,
        ));
        Services {
            own_node: tokio::spawn(own_node.run()),
            members: tokio::spawn(torngat_controller::membership::run(
                wired.store.clone(),
                Duration::from_secs(1),
            )),
            own_loop: tokio::spawn(ctl.clone().run_own_loop(Duration::from_millis(500))),
            follower: tokio::spawn(follow_serving(
                serves,
                desk.clone(),
                ctl,
                reports.clone(),
                data.to_path_buf(),
            )),
            seam,
            passed_on: None,
        }
    }

    /// The seam's servers, of this run of the controller program (`program`), each with its
    /// socket bound where `at` says ([`seam_sockets::SeamAt::bind`]): not served yet.
    fn seam(
        &self,
        at: &seam_sockets::SeamAt,
        program: torngat_seam::server::Program,
    ) -> Res<seam_sockets::SeamServers> {
        let h = &self.seam;
        let server = |seam: torngat_seam::Seam| {
            torngat_seam::server::Server::new(
                seam,
                h.source.clone(),
                h.records.clone(),
                h.cluster,
                h.ca_pem.clone(),
                program,
            )
        };
        // One, made as the sockets are bound: the time without a scheduling program counts from now.
        let says = torngat_seam::SchedulerSays::default();
        let serving = server(h.serving.clone())?.with_relay(h.relay.clone());
        let platform = server(h.platform.clone().with_scheduler_says(says.clone()))?;
        let scheduling = server(h.scheduling.clone().with_scheduler_says(says))?;
        let tenant = server(h.tenant.clone())?;
        let sockets = at.bind()?;
        Ok(seam_sockets::SeamServers {
            serving: (serving, sockets.serving),
            scheduling: (scheduling, sockets.scheduling),
            platform: (platform, sockets.platform),
            tenant: sockets.tenant.map(|s| (tenant, s)),
        })
    }
}

/// Follows what the serving program says of itself (`serves`, `Serving.State`; owner's decision
/// Q521 a), for ever. While it says that it serves, and only then: the keys a leader needs are
/// given on the peer listener with this controller (`desk`: its nodes' streams, for the boot
/// attestation, are the serving program's), and its node's report says that it runs the controller's
/// services, what lets the leader make it a voter (a node that does not run them never votes).
///
/// The first time it says so, the certificates a leader issued this node while it did not run
/// the services go ([`promotion::remove_leader_issued`]): the serving program has its own.
async fn follow_serving(
    mut serves: tokio::sync::watch::Receiver<bool>,
    desk: torngat_controller::controller_keys::Desk,
    ctl: torngat_controller::Controller,
    reports: program::Reports,
    data: PathBuf,
) {
    let mut open: Option<torngat_controller::controller_keys::DeskOpen> = None;
    let mut removed = false;
    loop {
        let on = *serves.borrow_and_update();
        if on {
            if !std::mem::replace(&mut removed, true)
                && let Err(e) = promotion::remove_leader_issued(&data)
            {
                tracing::error!(error = %e,
                    "cannot remove the certificates a leader issued this node: tried again at \
                     the next start");
            }
            open.get_or_insert_with(|| desk.open(ctl.clone()));
            reports.services(true);
            tracing::info!("the serving program serves: this node runs the controller's services");
        } else {
            if open.take().is_some() {
                tracing::warn!(
                    "the serving program does not serve any more: this node does not run the \
                     controller's services until it does again"
                );
            }
            reports.services(false);
        }
        if serves.changed().await.is_err() {
            // The server is gone: no serving program is connected to it.
            drop(open);
            reports.services(false);
            return std::future::pending().await;
        }
    }
}

/// The result of `run` once its stop sequence ended as `stopped`; `earlier` is what made it stop.
fn stop_result<E: Into<Box<dyn std::error::Error + Send + Sync>>>(
    earlier: Res<()>,
    stopped: Stopped<Result<(), E>>,
) -> Res<()> {
    match stopped {
        Stopped::Done(Ok(())) => earlier,
        Stopped::Done(Err(e)) => Err(e.into()),
        Stopped::Signalled => {
            tracing::warn!("second stop signal: ending at once, before the store has stopped");
            // A stop the operator asked for ends with 0; one that began with a fault stays a
            // failure, so that `Restart=on-failure` restarts the daemon.
            earlier
        }
        Stopped::TimedOut => {
            tracing::warn!(limit = ?STOP_LIMIT, "the stop took too long: ending at once");
            Err("the stop took too long".into())
        }
    }
}

/// How long the controller program's stop (and the agent's, which shares it) may take before
/// `torngatd` ends anyway. Its bounded parts: the seam's servers' `CALL_WITHIN` (30 s, #144
/// S2-6d), at the same time the desk's, for the calls that other controllers passed on (30 s too,
/// `torngat_seam::passed_on::Open::close`), and the second after which they cut a connection without a call, then the store's two
/// waits (for its files' holders to let go, `torngat_store::RELEASE_TIMEOUT`, then for their
/// close, `CLOSE_TIMEOUT`: 60 s together), 91 s.
/// `systemctl stop torngat-controller`, which the agent's own stop may be waiting for, first waits
/// for the scheduling program (its unit's `TimeoutStopSec=`, 10 s, #144 S2-8c), then for the
/// serving program (8 s, #144 S2-6e): 109 s; measured with systemd killing the first two at their
/// limits, 109.3 s. The rest is the room for that and for what has no bound of its own: the peer
/// listener's graceful close, Raft's stop (a disk suspended in one of its storage calls holds it) and
/// running volume formats (seconds). So the store
/// reports a slow close itself rather than being cut short by this limit (issue 397). Within the
/// units' `TimeoutStopSec` (120 s): a suspended disk (issue 160) that holds the stop longer still ends
/// here, before systemd's SIGKILL. The store survives an abrupt end by design (as after a power
/// loss). 90 s before S2-6d, 100 s before S2-8c.
const STOP_LIMIT: Duration = Duration::from_secs(112);

/// How a stop sequence ended ([`race_stop`]).
#[derive(Debug, PartialEq)]
enum Stopped<T> {
    Done(T),
    /// A second stop signal came first.
    Signalled,
    /// It took longer than its limit.
    TimedOut,
}

/// Runs `stop` until it ends, a second stop signal (`signal`), or `limit`, whichever comes first.
async fn race_stop<T>(
    stop: impl std::future::Future<Output = T>,
    signal: impl std::future::Future<Output = ()>,
    limit: Duration,
) -> Stopped<T> {
    tokio::select! {
        r = stop => Stopped::Done(r),
        () = signal => Stopped::Signalled,
        () = tokio::time::sleep(limit) => Stopped::TimedOut,
    }
}

/// Ends `torngatd run` with `result` at once, without dropping the runtime: the agent's tasks
/// are not dropped, so the tools they run (cryptsetup, the storage and network tools, the
/// `systemd-run` client of an image import) are not killed by this process (`kill_on_drop`), and
/// blocking tasks are not waited for. The stop sequence waited for running formats
/// ([`Formats::stop`]); the unit's `KillMode=mixed` sent its SIGTERM to this process only, so
/// systemd ends the tools still running with SIGKILL once it has ended. Instances run in units of
/// their own and are not touched.
fn exit_now(result: Res<()>) -> ! {
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    };
    std::process::exit(code)
}

/// SIGINT (Ctrl-C) or SIGTERM (`systemctl stop`).
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot catch SIGTERM: stopping on SIGINT only");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// The node's guest paths ([`torngat_agent::roles`]): the QEMU runtime and the instance network
/// (Open vSwitch, its DHCP and metadata) on a node that runs them; none at all on one that does
/// not.
type GuestPaths = (
    Option<torngat_agent::qemu::QemuRuntime>,
    Option<torngat_agent::net::Ovs<torngat_agent::net::System>>,
);

/// [`GuestPaths`] for a node that runs them (`guests`) or not; `exe` is run as the DHCP process.
fn guest_paths(guests: bool, exe: &Path) -> GuestPaths {
    if !guests {
        return (None, None);
    }
    (
        Some(torngat_agent::qemu::QemuRuntime::new(Default::default())),
        Some(torngat_agent::net::Ovs::new(
            torngat_agent::net::System::default(),
            Some(exe.to_path_buf()),
        )),
    )
}

/// The agent, with the node's real datapath, and its guest paths when its roles and instances say
/// so ([`by_roles`]).
async fn agent<D: torngat_agent::storage::Drivers + Clone>(
    cfg: torngat_agent::AgentConfig,
    drivers: D,
) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/torngatd"));
    by_roles(
        cfg.follow.as_ref().map(|f| f.dir.as_path()),
        torngat_agent::qemu::instances_kept,
        torngat_agent::qemu::trim_console_logs,
        || {
            let tables = torngat_agent::net::Ovs::new(torngat_agent::net::System::default(), None);
            until_emptied(tables, torngat_agent::STORAGE_RETRY)
        },
        |guests| {
            let (runtime, network) = guest_paths(guests, &exe);
            let (cfg, drivers) = (cfg.clone(), drivers.clone());
            async move {
                torngat_agent::run_with(
                    cfg,
                    runtime,
                    drivers,
                    Cryptsetup,
                    torngat_agent::import::QemuImg::default(),
                    network,
                    Some(torngat_agent::ready::READY_FILE.into()),
                )
                .await
            }
        },
    )
    .await;
}

/// Empties the instance network's tables (`tables`: [`torngat_agent::net::Network::clear`]),
/// tried again every `pace` until it succeeds: an earlier run may have left an instance's data
/// there (a crash before it emptied them). The first failure and the success after it are logged.
async fn until_emptied<N: torngat_agent::net::Network>(mut tables: N, pace: Duration) {
    let mut failed = false;
    loop {
        match tables.clear().await {
            Ok(()) => {
                if failed {
                    tracing::info!("the instance network's tables are emptied");
                }
                return;
            }
            Err(e) => {
                if !failed {
                    tracing::error!(error = %e,
                        "the instance network's tables cannot be emptied: tried again");
                }
                failed = true;
            }
        }
        tokio::time::sleep(pace).await;
    }
}

/// Runs the agent (`run`, told whether it runs the node's guest paths) until it must stop,
/// starting it again each time whether it runs them changes. Decided before each start from the
/// roles kept in `dir` and the instances the node keeps state of (`instances`):
/// [`torngat_agent::roles::guests`]. Beside the agent, until it stops: `trim` (keeping the console
/// logs small) while the guest paths run, `empty` (the instance network's tables emptied:
/// [`until_emptied`]) while they do not.
async fn by_roles<I, T, TF, E, EF, F, RF>(
    dir: Option<&Path>,
    instances: I,
    trim: T,
    empty: E,
    mut run: F,
) where
    I: Fn() -> std::io::Result<usize>,
    T: Fn() -> TF,
    TF: std::future::Future<Output = ()> + Send + 'static,
    E: Fn() -> EF,
    EF: std::future::Future<Output = ()> + Send + 'static,
    F: FnMut(bool) -> RF,
    RF: std::future::Future<Output = torngat_agent::Stopped>,
{
    loop {
        let roles = dir.and_then(torngat_agent::roles::read);
        let guests = torngat_agent::roles::guests(roles.as_ref(), &instances()).run();
        let beside = if guests {
            tokio::spawn(trim())
        } else {
            tokio::spawn(empty())
        };
        let stopped = run(guests).await;
        beside.abort();
        let _ = beside.await;
        match stopped {
            torngat_agent::Stopped::Roles => {
                tracing::info!("the agent starts again: whether it runs its guest paths changed");
            }
            torngat_agent::Stopped::Setup => return,
        }
    }
}

/// What `main` says when an argument holds PEM armour; it shows none of the argument.
const ARMOUR_REFUSED: &str = "an argument holds PEM armour (five dashes): it is key text, not \
     shown, and nothing was done. Give a file by its path, and a key by its fingerprint";

/// Whether an argument holds PEM armour (`-----`): a key file pasted by mistake (#257). Looked at
/// before parsing, so that no free text (a name, a host, a device) carries it into a message or a
/// record. `torngatd`'s parser reads no `TORNGAT_` variable.
fn armoured(args: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    args.into_iter()
        .any(|a| a.to_string_lossy().contains("-----"))
}

fn main() -> std::process::ExitCode {
    if armoured(std::env::args_os().skip(1)) {
        eprintln!("error: {ARMOUR_REFUSED}");
        return std::process::ExitCode::from(2);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(main_async()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::from(exit_status(&*e))
        }
    }
}

async fn main_async() -> Res<()> {
    // Logs go to stderr; stdout carries command output (e.g. `tpm-pin`).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "info,openraft=warn,raft_log=warn,openraft_log_wal=warn,chunked_wal=warn,fjall=warn,lsm_tree=warn,tss_esapi=warn".into()
            }),
        )
        .init();
    match Cli::parse().cmd {
        #[cfg(feature = "tpm")]
        Cmd::TpmHelper { tcti } => Ok(tokio::task::spawn_blocking(move || {
            torngat_agent::tpm_helper::serve(
                &tcti,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )
        })
        .await??),
        #[cfg(not(feature = "tpm"))]
        Cmd::TpmHelper { .. } => Err("this torngatd was built without TPM support".into()),
        Cmd::StopGuests { timeout_secs } => {
            // Only when the node shuts down: stopping the unit by hand must not stop the guests
            // (torngatd would start them again).
            let state = tokio::process::Command::new("/usr/bin/systemctl")
                .arg("is-system-running")
                .output()
                .await?;
            if String::from_utf8_lossy(&state.stdout).trim() != "stopping" {
                eprintln!("the node is not shutting down: the guests are left running");
                return Ok(());
            }
            let rt = torngat_agent::qemu::QemuRuntime::new(torngat_agent::qemu::QemuConfig {
                stop_timeout: Duration::from_secs(timeout_secs),
                ..Default::default()
            });
            for (instance, e) in rt.stop_all().await {
                eprintln!("instance {instance}: {e}; systemd stops it");
            }
            Ok(())
        }
        Cmd::Init {
            data,
            name,
            tpm,
            tpm_device,
            tpm_ca,
            allow_unsealed_root,
            roles,
            peer_address,
            boot_attestation,
            admin_key,
            controller_child,
        } => {
            check_root_sealed(allow_unsealed_root)?;
            let launch = offline::Launch::for_node(&data, controller_child)?;
            let args = offline::node_half::InitArgs {
                name,
                admin_key,
                tpm,
                boot_attestation,
                tpm_device,
                tpm_ca,
                roles,
                peer_address,
                boot_log: PathBuf::from(torngat_agent::BOOT_EVENT_LOG),
            };
            offline::node_half::init(&data, &args, &launch)
        }
        Cmd::SetController { data, controller } => {
            torngat_agent::stage::require_root()?;
            set_controller(&data, &controller)?;
            println!(
                "This node dials {controller} when torngatd starts, and has forgotten its list \
                 of controllers: it learns the list again from the controller that leads."
            );
            Ok(())
        }
        Cmd::NewRecoveryCode {
            data,
            controller_child,
        } => offline::node_half::new_recovery_code(
            &data,
            &offline::Launch::for_node(&data, controller_child)?,
        ),
        Cmd::SetAdminKey {
            data,
            fingerprint,
            name,
            controller_child,
        } => offline::node_half::set_admin_key(
            &data,
            &fingerprint,
            &name,
            &offline::Launch::for_node(&data, controller_child)?,
        ),
        Cmd::Restore {
            data,
            backup,
            tpm_device,
            allow_unsealed_root,
            peer_address,
            keep_standby,
            name,
            admin_key,
            controller_child,
        } => {
            check_root_sealed(allow_unsealed_root)?;
            let keep = keep_standby
                .iter()
                .map(|n| node_name(n))
                .collect::<Res<_>>()?;
            let launch = offline::Launch::for_node(&data, controller_child)?;
            let args = offline::node_half::RestoreArgs {
                backup,
                tpm_device,
                peer_address,
                keep,
                name,
                admin_key,
            };
            offline::node_half::restore(&data, &args, &mut read_line, &mut read_code, &launch)
        }
        Cmd::RecoverStore {
            data,
            without,
            keep_standby,
            admin_key,
            show,
            controller_child,
        } => {
            // Checked here, before anything is opened; the controller half reads them again.
            if !show {
                recover::Asked::parse(admin_key.as_deref(), &without, &keep_standby)?;
            }
            let command = offline::wire::Command::RecoverStore {
                show,
                admin_key,
                without,
                keep: keep_standby,
            };
            let launch = offline::Launch::for_node(&data, controller_child)?;
            offline::node_half::recover_store(&data, command, &launch)
        }
        Cmd::HostImage { cmd } => host_update(cmd).await,
        Cmd::Member {
            cmd:
                MemberCmd::Reset {
                    data,
                    controller,
                    replaced,
                    controller_child,
                },
        } => offline::node_half::reset_cmd(
            &data,
            controller.as_deref(),
            replaced,
            &offline::Launch::for_node(&data, controller_child)?,
        ),
        Cmd::DhcpServer { tap, leases } => Ok(torngat_agent::dhcp::serve(&tap, &leases).await?),
        Cmd::MetadataServer { listen, table } => {
            Ok(torngat_agent::metadata::serve(listen, &table).await?)
        }
        Cmd::TpmPin { tpm_device } => {
            println!("{}", node_key::ek_pin(&tpm_device)?);
            Ok(())
        }
        Cmd::Join {
            data,
            controller,
            token_file,
            name,
            join_port,
            control_port,
            tpm,
            tpm_device,
            allow_unsealed_root,
        } => {
            let root = check_root_sealed(allow_unsealed_root)?;
            join(
                data,
                controller,
                token_file,
                name,
                (join_port, control_port),
                (tpm, tpm_device),
                root,
            )
            .await
        }
        Cmd::Renew {
            data,
            token_file,
            controller,
            join_port,
        } => renew(data, token_file, controller, join_port).await,
        Cmd::Run {
            data,
            socket,
            control,
            controller_child,
            controller_external,
            api_tls,
            platform_api,
            platform_api_tls,
            join,
            fake_storage,
            fake_storage_gib,
        } => {
            let listen = [
                ("--api-tls", api_tls),
                ("--platform-api", platform_api),
                ("--platform-api-tls", platform_api_tls),
                ("--join", join),
            ];
            let driver = storage_drivers(fake_storage, fake_storage_gib);
            let child = match (controller_child, controller_external) {
                (true, _) => Some(Some(child_flags(control, listen))),
                (false, true) => Some(None),
                (false, false) => None,
            };
            run(data, socket, child, control, driver).await
        }
        Cmd::Controller {
            data,
            socket,
            control,
            with_parent,
            seam_dir,
        } => {
            program::controller(program::Args {
                data,
                socket,
                control,
                with_parent,
                seam: seam_dir.map_or(seam_sockets::SeamAt::Node, seam_sockets::SeamAt::Test),
            })
            .await
        }
        Cmd::Serve {
            data,
            api_tls: _,
            platform_api: _,
            platform_api_tls: _,
            control,
            join,
            with_parent,
            seam_dir,
        } => {
            serve::serve(serve::Args {
                data,
                control,
                join,
                with_parent,
                seam_dir,
            })
            .await
        }
        Cmd::Schedule {
            with_parent,
            seam_dir,
        } => {
            schedule::schedule(schedule::Args {
                with_parent,
                seam_dir,
            })
            .await
        }
        Cmd::ControllerWipe { data, socket } => program::wipe(data, socket).await,
        Cmd::ServeWipe { data } => serve_wipe::wipe(&data),
        Cmd::Platform {
            data,
            platform_api: api,
            platform_api_tls: api_tls,
            with_parent,
            seam_dir,
        } => {
            platform::platform(platform::Args {
                data,
                api,
                api_tls,
                with_parent,
                seam_dir,
            })
            .await
        }
        Cmd::PlatformWipe { data } => serve_wipe::wipe_platform(&data),
        Cmd::Tenant {
            data,
            api_tls,
            api_browsers,
            sites,
            with_parent,
            seam_dir,
            #[cfg(feature = "test-util")]
            providers_at,
        } => {
            tenant::tenant(tenant::Args {
                data,
                api_tls,
                api_browsers,
                sites,
                with_parent,
                seam_dir,
                #[cfg(feature = "test-util")]
                providers_at,
            })
            .await
        }
        Cmd::Web {
            listen,
            sites,
            pages,
        } => {
            web::web(web::Args {
                listen,
                sites,
                pages,
            })
            .await
        }
        Cmd::TenantWipe { data } => serve_wipe::wipe_tenant(&data),
        Cmd::ControllerHalf { data } => offline::controller_half::main(data).await,
    }
}

/// The rule for a TPM test without a software TPM, shared with the other TPM test programs.
#[cfg(test)]
#[path = "../../agent/tests/support/tpm_env.rs"]
mod tpm_env;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// What another process does between a command's first check and [`hold_fresh`]'s lock, in
    /// tests: run once, by the next [`hold_fresh`] on this thread ([`set_up_meanwhile`]).
    type Meanwhile = Box<dyn FnOnce(&Path)>;
    thread_local! {
        pub(crate) static SET_UP_MEANWHILE: std::cell::RefCell<Option<Meanwhile>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The node in `data` is set up (half: `identity/`, or whole: `node.json`, as `whole` says)
    /// by "another process" just after the next [`hold_fresh`] on this thread takes the
    /// directory, before its check.
    pub(crate) fn set_up_meanwhile(whole: bool) {
        SET_UP_MEANWHILE.set(Some(Box::new(move |data| {
            if whole {
                std::fs::write(data.join("node.json"), "{}").unwrap();
            } else {
                private_dir(&data.join("identity")).unwrap();
            }
        })));
    }

    /// Whether [`set_up_meanwhile`]'s setup ran: the command took the directory through
    /// [`hold_fresh`].
    pub(crate) fn set_up_ran() -> bool {
        SET_UP_MEANWHILE.with_borrow(Option::is_none)
    }

    /// #139: a directory let go is free at once, also while another copy of its descriptor is open,
    /// as a process just started by another thread has until it executes its program.
    #[test]
    fn a_directory_let_go_is_free_while_a_copy_of_its_descriptor_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let held = hold_state(dir.path()).unwrap();
        let copy = held.0.try_clone().unwrap();
        assert!(hold_state(dir.path()).is_err(), "held");
        drop(held);
        drop(hold_state(dir.path()).unwrap());
        drop(copy);
    }

    /// [`hold_fresh`] on a half-set-up directory (`identity/` and no `node.json`), which a check
    /// for `node.json` alone passes: `fresh_node` under the lock refuses it, and the directory is
    /// let go. On an empty one it holds the directory.
    #[test]
    fn hold_fresh_checks_again_under_the_lock_and_lets_go_when_it_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("torngat");
        data_root(&data).unwrap();
        let held = hold_fresh(&data, STOP_FIRST, fresh_node).unwrap();
        let e = hold_state(&data).unwrap_err().to_string();
        assert!(e.contains("torngatd is running"), "{e}");
        drop(held);
        private_dir(&data.join("identity")).unwrap();
        fresh(&data).unwrap();
        let e = hold_fresh(&data, STOP_FIRST, fresh_node)
            .unwrap_err()
            .to_string();
        assert!(e.contains("holds a partial setup"), "{e}");
        drop(hold_state(&data).unwrap());
    }

    /// `join` checks again for a node under the lock (#227): a node set up by another join
    /// between its first check and the lock is refused, before any key is made or written.
    #[tokio::test]
    async fn a_node_set_up_while_join_took_the_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("torngat");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "not used").unwrap();
        set_up_meanwhile(true);
        let e = join(
            data.clone(),
            "127.0.0.1".into(),
            token_file,
            "n2".into(),
            (1, 1),
            (TpmMode::Off, "none".into()),
            DiskProtection::NoMarker,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            set_up_ran(),
            "join did not take the directory with hold_fresh: {e}"
        );
        assert!(e.contains("already holds a node"), "{e}");
        assert!(!data.join("identity").exists(), "a key made");
    }

    /// #144 step 1, S1-7b (Q16 a): the exit status of a recovery cut short is pinned. The agent
    /// of one release reads the program of the same release, but the value is also what a node's
    /// status is made of: a change is a change of the contract, not a refactoring.
    #[test]
    fn the_exit_status_of_a_recovery_cut_short_is_pinned() {
        assert_eq!(EXIT_RECOVERY_CUT_SHORT, 78);
        assert!(!matches!(EXIT_RECOVERY_CUT_SHORT, 0..=2 | 200..));
    }

    /// RR-2 (#240, Q50 a): the wipe's exit statuses are pinned, as the agent reads them to report a
    /// membership `clearing` with a reason: a change is a change of what a node reports. Each is
    /// its own, none is systemd's (200 and above), 0, 1 or 2; and `torngatd` ends with each on its
    /// error.
    #[test]
    fn the_wipe_s_exit_statuses_are_pinned() {
        assert_eq!(
            (EXIT_BUSY, EXIT_NO_EVIDENCE, EXIT_RECOVERY_CUT_SHORT),
            (75, 77, 78)
        );
        for s in [EXIT_BUSY, EXIT_NO_EVIDENCE] {
            assert!(!matches!(s, 0..=2 | 200..), "{s}");
        }
        let busy = Busy(PathBuf::from("/var/lib/torngat-controller"), STOP_FIRST);
        assert_eq!(exit_status(&busy), EXIT_BUSY);
        assert_eq!(exit_status(&kept::NoEvidence::Copy(5)), EXIT_NO_EVIDENCE);
        let store = kept::NoEvidence::Store(PathBuf::from("store"));
        assert_eq!(exit_status(&store), EXIT_NO_EVIDENCE);
    }

    /// The stop order: the membership task ends before the socket stops serving (a restart or a
    /// wipe of the program under way is finished while the program can still ask the agent).
    #[tokio::test(start_paused = true)]
    async fn the_membership_ends_before_the_socket_stops() {
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let membership = {
            let ended = ended.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                ended.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        };
        let (stop_serving, mut serving_stopped) = tokio::sync::watch::channel(false);
        let serving = {
            let ended = ended.clone();
            tokio::spawn(async move {
                let _ = serving_stopped.wait_for(|s| *s).await;
                ended.load(std::sync::atomic::Ordering::SeqCst)
            })
        };
        // The serving task's answer is read here, so it is not handed over.
        membership_then_socket(
            Some(membership),
            &stop_serving,
            None::<tokio::task::JoinHandle<()>>,
        )
        .await;
        assert!(
            serving.await.unwrap(),
            "the socket stopped before the membership ended"
        );
    }

    /// An older base image, without the controller's user: the agent runs on without a
    /// supervisor (nothing starts the controller's unit), instead of the whole agent failing.
    #[test]
    fn without_the_controller_user_the_agent_runs_without_a_supervisor() {
        let without = "root:x:0:0:root:/root:/bin/bash\n";
        assert!(systemd_supervisor(without, None).is_none());
        let with = format!("{without}torngat-controller:x:997:996::/:/usr/sbin/nologin\n");
        let (_, socket) = systemd_supervisor(&with, None).unwrap();
        assert_eq!(
            (socket.path, socket.peer_uid, socket.group),
            (PathBuf::from(torngat_local::SOCKET), 997, 996)
        );
    }

    /// #144 S1-3: `init` writes the first member's record, then its pin, and `node.json` only once
    /// its setup ended: an `init` cut between the two (or anywhere before `node.json`) leaves a
    /// store, its member key and no `node.json`, which a new `init`, or a `restore` on that
    /// directory, refuses until it is removed. A store with a record and no pin is never run.
    #[test]
    fn an_init_cut_short_before_its_pin_is_refused() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        for dir in ["pki", "store", "identity", "keys"] {
            std::fs::create_dir(d.join(dir)).unwrap();
        }
        member_key::MemberKey::load_or_make(d, torngat_members::FIRST_ID).unwrap();
        // Each half checks its own directory (#144 step 1, S1-7b), here one directory for both.
        for e in [fresh_node(d), fresh_controller(d)] {
            let e = e.unwrap_err().to_string();
            assert!(e.contains("holds a partial setup"), "{e}");
        }
        std::fs::remove_dir(d.join("store")).unwrap();
        assert!(
            fresh_node(d).is_err() && fresh_controller(d).is_err(),
            "any of what the setup made"
        );
    }

    /// The TPM tests below (and those of `own_ak`) share one software TPM, which serves one client
    /// at a time and has few object slots. This holds them one at a time within `cargo test`;
    /// under nextest, where each test is a process of its own, the `swtpm` group of
    /// `.config/nextest.toml` does, by name.
    #[cfg(feature = "tpm")]
    pub(crate) static TPM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A controller whose cluster requires TPMs, with one join token, for `torngatd join` with a
    /// software TPM (`out=$(scripts/swtpm.sh start) && eval "$out"`).
    #[cfg(feature = "tpm")]
    struct TpmCluster {
        dir: tempfile::TempDir,
        store: torngat_store::Store,
        ca: std::sync::Arc<torngat_pki::Ca>,
        join_port: u16,
        token_file: PathBuf,
        tcti: String,
    }

    #[cfg(feature = "tpm")]
    impl TpmCluster {
        /// `None` without a software TPM: the test is skipped.
        async fn start() -> Option<Self> {
            use std::sync::Arc;
            use torngat_controller::{CertSlot, JoinService, Stop, keys};
            use torngat_store::testnet::TestNet;
            use torngat_store::{Node, Precondition, Store, default_config};
            let tcti = crate::tpm_env::tcti_or_skip()?;
            let ek_ca = std::env::var("TORNGAT_TEST_EK_CA").expect("TORNGAT_TEST_EK_CA");
            let dir = tempfile::tempdir().unwrap();
            let net = TestNet::default();
            let store = Store::open(
                &dir.path().join("store"),
                1,
                default_config(),
                net.factory(1),
            )
            .await
            .unwrap();
            net.register(1, store.raft().clone());
            store
                .initialize(std::collections::BTreeMap::from([(1, Node::default())]))
                .await
                .unwrap();
            store
                .raft()
                .wait(Some(Duration::from_secs(10)))
                .current_leader(1, "leader")
                .await
                .unwrap();
            let put = |k, v: Vec<u8>| store.put(k, v, Precondition::None);
            // TPMs are required, the boot attestation is not, and the software TPM's vendor is trusted.
            let policy = torngat_pki::TpmPolicy { required: true };
            put(
                keys::tpm_policy().unwrap(),
                serde_json::to_vec(&policy).unwrap(),
            )
            .await
            .unwrap();
            let boot =
                torngat_pki::BootPolicy::missing(&torngat_pki::TpmPolicy { required: false });
            put(
                keys::boot_policy().unwrap(),
                serde_json::to_vec(&boot).unwrap(),
            )
            .await
            .unwrap();
            let anchors = torngat_pki::pem_certs(&std::fs::read(ek_ca).unwrap()).unwrap();
            torngat_controller::tpm_roots::write(&store, &anchors)
                .await
                .unwrap();
            let ca = Arc::new(torngat_pki::Ca::generate().unwrap());
            let c = ca.issue_controller().unwrap();
            let cert = Arc::new(
                CertSlot::from_pem(c.chain_pem.as_bytes(), c.key_pem.unwrap().as_bytes()).unwrap(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let join_port = listener.local_addr().unwrap().port();
            tokio::spawn(torngat_controller::serve_join(
                JoinService::new(
                    torngat_seam::Seam::serving(store.clone(), None).with_operations(Arc::new(
                        torngat_controller::signing::Signing::new(store.clone(), ca.clone()),
                    )),
                ),
                listener,
                cert,
                None,
                Stop::never(),
            ));
            let token = torngat_pki::JoinToken::generate().unwrap();
            let rec = token.record(None, time::Duration::hours(1), String::new());
            put(
                keys::join_token(token.id()).unwrap(),
                serde_json::to_vec(&rec).unwrap(),
            )
            .await
            .unwrap();
            let token_file = dir.path().join("token");
            std::fs::write(&token_file, token.encode(&ca.hash())).unwrap();
            Some(Self {
                dir,
                store,
                ca,
                join_port,
                token_file,
                tcti,
            })
        }

        /// The node's data directory.
        fn data(&self) -> PathBuf {
            self.dir.path().join("node")
        }

        /// `torngatd join` of node `n1` with a TPM key, its root as `root` says.
        async fn join(&self, root: DiskProtection) -> Res<()> {
            self.join_with(self.join_port, self.token_file.clone(), root)
                .await
        }

        async fn join_with(&self, port: u16, token_file: PathBuf, root: DiskProtection) -> Res<()> {
            join(
                self.data(),
                "127.0.0.1".into(),
                token_file,
                "n1".into(),
                (port, 1),
                (TpmMode::On, self.tcti.clone()),
                root,
            )
            .await
        }

        /// A file with a token of this cluster that the controller does not know.
        fn unknown_token(&self) -> PathBuf {
            let file = self.dir.path().join("unknown-token");
            let token = torngat_pki::JoinToken::generate().unwrap();
            std::fs::write(&file, token.encode(&self.ca.hash())).unwrap();
            file
        }

        /// The node key's file and the attestation key's, as they are (never printed).
        fn key_files(&self) -> [Option<Vec<u8>>; 2] {
            let ident = self.data().join("identity");
            ["node.tpmkey", node_key::AK_FILE].map(|f| std::fs::read(ident.join(f)).ok())
        }

        /// Whether the node key's file and the attestation key's are there.
        fn has_key_files(&self) -> [bool; 2] {
            self.key_files().map(|f| f.is_some())
        }

        /// Whether the node certificate the join wrote is for the key in the key file.
        fn enrolled_key_is_saved(&self) -> bool {
            let ident = self.data().join("identity");
            let blob = std::fs::read(ident.join("node.tpmkey")).unwrap();
            let key = torngat_agent::tpm::TpmKey::load(&self.tcti, &blob)
                .expect("the TPM loads the saved node key");
            let csr = key.csr().expect("the saved node key signs a CSR");
            let saved = torngat_pki::ca::csr_spki_sha256(&csr).unwrap();
            let chain = std::fs::read(ident.join("node.pem")).unwrap();
            let leaf = torngat_pki::pem_certs(&chain).unwrap().remove(0);
            torngat_pki::spki_sha256(&leaf).unwrap() == saved
        }
    }

    /// A join the controller refuses for the root disk's state leaves no key file: none is
    /// written before the controller accepts to begin the join. After sealing, the same token
    /// enrolls the key that join makes.
    #[cfg(feature = "tpm")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_refused_for_the_root_disk_leaves_no_key_file() {
        let _tpm = TPM.lock().await;
        let Some(c) = TpmCluster::start().await else {
            return;
        };
        // Refused: the root file system is not sealed yet. The token is kept, and no key file.
        for root in [DiskProtection::Provisional, DiskProtection::Unprotected] {
            let err = c.join(root).await.unwrap_err();
            assert!(err.to_string().contains("requires TPMs"), "{err}");
            assert_eq!(c.has_key_files(), [false, false], "{root:?}");
        }
        // Sealed, the same token enrolls the key this join made, which it saved.
        c.join(DiskProtection::NoMarker)
            .await
            .expect("the join of a sealed node enrolls");
        assert!(c.enrolled_key_is_saved());
        c.store.shutdown().await.unwrap();
    }

    /// A join that stops before the controller accepted to begin it (the controller cannot be
    /// reached, or refuses the token) leaves no key file either, and the next join makes its own.
    #[cfg(feature = "tpm")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_that_stops_before_the_controller_accepts_it_leaves_no_key_file() {
        let _tpm = TPM.lock().await;
        let Some(c) = TpmCluster::start().await else {
            return;
        };
        // Nothing listens on that port any more.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let err = c
            .join_with(closed, c.token_file.clone(), DiskProtection::NoMarker)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cannot reach"), "{err}");
        assert_eq!(c.has_key_files(), [false, false]);
        // A token the controller does not know.
        let err = c
            .join_with(c.join_port, c.unknown_token(), DiskProtection::NoMarker)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid join token"), "{err}");
        assert_eq!(c.has_key_files(), [false, false]);
        c.join(DiskProtection::NoMarker)
            .await
            .expect("the join of a sealed node enrolls");
        assert!(c.enrolled_key_is_saved());
        c.store.shutdown().await.unwrap();
    }

    /// A key file from an earlier run is resumed: a refusal, for the root disk or another reason,
    /// neither deletes nor replaces it, nor the attestation key beside it.
    #[cfg(feature = "tpm")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_join_keeps_the_key_file_of_an_earlier_run() {
        let _tpm = TPM.lock().await;
        let Some(c) = TpmCluster::start().await else {
            return;
        };
        let ident = c.data().join("identity");
        std::fs::create_dir_all(&ident).unwrap();
        let (key, blob) = torngat_agent::tpm::TpmKey::create(&c.tcti)
            .expect("the TPM makes the earlier run's key");
        drop(key); // flushed from the TPM: one TPM client, and few object slots
        std::fs::write(ident.join("node.tpmkey"), &blob).unwrap();
        std::fs::write(ident.join(node_key::AK_FILE), b"an earlier attestation key").unwrap();
        let before = c.key_files();
        let err = c.join(DiskProtection::Provisional).await.unwrap_err();
        assert!(err.to_string().contains("requires TPMs"), "{err}");
        assert!(
            c.key_files() == before,
            "the earlier run's key files changed"
        );
        let err = c
            .join_with(c.join_port, c.unknown_token(), DiskProtection::NoMarker)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid join token"), "{err}");
        assert!(
            c.key_files() == before,
            "the earlier run's key files changed"
        );
        c.store.shutdown().await.unwrap();
    }

    /// The software TPM's vendor CA (`scripts/swtpm.sh`): it signed the TPM's endorsement
    /// certificate.
    #[cfg(feature = "tpm")]
    fn ek_ca() -> PathBuf {
        PathBuf::from(std::env::var("TORNGAT_TEST_EK_CA").expect("TORNGAT_TEST_EK_CA"))
    }

    /// The boot of the machine of the software TPM at `tcti`: its PCR 7 made a real boot's (the
    /// fixture's, `TpmKey::test_boot_log`), whose event log is written in `dir` (`boot.log`) and
    /// returned.
    #[cfg(feature = "tpm")]
    fn test_boot(dir: &Path, tcti: &str) -> Vec<u8> {
        let (key, _) = torngat_agent::tpm::TpmKey::create(tcti).unwrap();
        let log = key.test_boot_log().unwrap();
        drop(key); // flushed: the TPM has few object slots
        std::fs::write(dir.join("boot.log"), &log).unwrap();
        log
    }

    /// The administrator key of the clusters these tests set up.
    #[cfg(feature = "tpm")]
    fn admin_key() -> String {
        format!("torngatk1-sha256:{}", "ab".repeat(32))
    }

    /// `torngatd init` of controller `c1` in `data`, its controller half in this process: its key
    /// in the software TPM at `tcti` (required), the boot attestation required and its signers read
    /// from the boot log in `dir` ([`test_boot`]), `tpm_ca` the vendor roots.
    #[cfg(feature = "tpm")]
    fn init_with_tpm(data: &Path, dir: &Path, tcti: &str, tpm_ca: Vec<PathBuf>) -> Res<()> {
        let args = offline::node_half::InitArgs {
            name: "c1".into(),
            admin_key: admin_key(),
            tpm: TpmRequirement::Required,
            boot_attestation: boot::BootAttestation::Required,
            tpm_device: tcti.into(),
            tpm_ca,
            roles: vec![NodeRole::Controller, NodeRole::Compute],
            peer_address: "192.0.2.10:7445".parse().unwrap(),
            boot_log: dir.join("boot.log"),
        };
        let launch = offline::Launch::in_process(controller_dir(data).unwrap(), false);
        offline::node_half::init(data, &args, &launch)
    }

    /// The store of the controller set up in `data` (stopped), opened as its one voter (the
    /// member its `node.json` names), leading.
    #[cfg(feature = "tpm")]
    async fn own_store(data: &Path) -> torngat_store::Store {
        let id = node_config(data).unwrap().member.expect("a member").id;
        let store = torngat_store::Store::open(
            &member::store_dir(&controller_dir(data).unwrap()),
            id,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        leading(&store).await.unwrap();
        store
    }

    /// #441: what step 8 of the giving of the keys a leader needs (`controller_keys::give`, when
    /// the node `c1` set up in `data` is given the role `controller` back) asks of it, with its
    /// TPM at `tcti` and `log` its boot's event log. Its identity must record an attestation key
    /// (else the proof is not asked: `cannot_prove`, `no_attestation_key`); that key, loaded from
    /// the node's files as `torngatd run` loads it, quotes the boot over a fresh nonce; and the
    /// controller's own check of the answer passes it (`torngat_controller::boot::check_answer`,
    /// against the boot policy the store holds). The identity.
    #[cfg(feature = "tpm")]
    fn proves_its_boot(data: &Path, tcti: &str, log: &[u8]) -> torngat_pki::NodeIdentity {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (ident, policy) = rt.block_on(async {
            let store = own_store(data).await;
            let c1 = Name::new("c1").unwrap();
            let v = store
                .get(&torngat_controller::keys::node_identity(&c1).unwrap())
                .await
                .unwrap()
                .expect("the node's identity");
            let ident: torngat_pki::NodeIdentity = serde_json::from_slice(&v.value).unwrap();
            let policy = torngat_controller::boot::policy(&store).await.unwrap();
            store.shutdown().await.unwrap();
            (ident, policy)
        });
        assert!(policy.required, "the boot attestation is required");
        let ak_sha256 = ident
            .ak_sha256
            .clone()
            .expect("an attestation key on record (step 8 says no_attestation_key without one)");
        let files = data.join("identity");
        let read = |f: &str| std::fs::read(files.join(f)).unwrap();
        let key = torngat_agent::tpm::TpmKey::load(tcti, &read("node.tpmkey")).unwrap();
        key.load_ak(&read(node_key::AK_FILE)).unwrap();
        let nonce = torngat_pki::random::<32>().unwrap();
        let q = key.quote(&nonce).unwrap();
        drop(key); // flushed: the TPM has few object slots
        let ev = torngat_attest::boot::Evidence {
            quote: &q.quote,
            signature: &q.signature,
            pcr7: &q.pcr7,
            pcr11: &q.pcr11,
            log,
        };
        let checked =
            torngat_controller::boot::check_answer(&ak_sha256, &q.ak_public, &nonce, &ev, &policy);
        assert!(checked.is_ok(), "{:?}", checked.err().map(|r| r.reason));
        ident
    }

    /// #441 (fails before the fix: `init` recorded no attestation key): the first node, set up by
    /// `init` with its key in its TPM, holds an attestation key its identity records, with which it
    /// proves its boot as step 8 asks when it is given the role `controller` back.
    #[cfg(feature = "tpm")]
    #[test]
    fn the_node_init_sets_up_proves_its_boot_with_the_attestation_key_it_records() {
        let _tpm = TPM.blocking_lock();
        let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let log = test_boot(dir.path(), &tcti);
        let data = dir.path().join("torngat");
        init_with_tpm(&data, dir.path(), &tcti, vec![ek_ca()]).unwrap();
        let ident = proves_its_boot(&data, &tcti, &log);
        // The endorsement key whose TPM proved it, and the key's file kept as the node key's.
        assert_eq!(ident.ek_sha256, Some(node_key::ek_pin(&tcti).unwrap()));
        let ak = std::fs::metadata(data.join("identity").join(node_key::AK_FILE)).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&ak.permissions()) & 0o777,
            0o600
        );
    }

    /// #441 (fails before the fix: a restore on an empty state directory recorded no attestation
    /// key): a controller restored from a backup onto a new machine holds an attestation key its
    /// identity records, with which it proves its boot as step 8 asks.
    #[cfg(feature = "tpm")]
    #[test]
    fn a_controller_restored_onto_a_new_machine_proves_its_boot_with_the_key_it_records() {
        let _tpm = TPM.blocking_lock();
        let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let log = test_boot(dir.path(), &tcti);
        let old = dir.path().join("old");
        init_with_tpm(&old, dir.path(), &tcti, vec![ek_ca()]).unwrap();
        let (file, code) = backup_of(&old, dir.path());
        let new = dir.path().join("new");
        restore_with_tpm(&new, file, code, &tcti).unwrap();
        proves_its_boot(&new, &tcti, &log);
    }

    /// A backup of the store of the controller set up in `data` (stopped), sealed for a recovery
    /// code made here: its file (in `dir`) and the code.
    #[cfg(feature = "tpm")]
    fn backup_of(data: &Path, dir: &Path) -> (PathBuf, zeroize::Zeroizing<String>) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (sealed, code) = rt.block_on(async {
            let store = own_store(data).await;
            let cdata = controller_dir(data).unwrap();
            let platform_key = load_platform_key(&store, &cdata).await.unwrap();
            let code = backup::new_code(&store, &platform_key).await.unwrap();
            let backups = backup::Backups {
                store: store.clone(),
                platform_key: Arc::new(platform_key),
                data: cdata.clone(),
                name: Name::new("c1").unwrap(),
                cluster: store_uid(&cdata).unwrap(),
            };
            let sealed = backups.make().await.unwrap().expect("a backup");
            store.shutdown().await.unwrap();
            (sealed, code.encode().unwrap())
        });
        let file = dir.join("backup");
        std::fs::write(&file, sealed).unwrap();
        (file, code)
    }

    /// `torngatd restore` of the backup `file` (sealed for `code`) onto the empty state directory
    /// `data`, its controller half in this process, its key in the software TPM at `tcti`.
    #[cfg(feature = "tpm")]
    fn restore_with_tpm(
        data: &Path,
        file: PathBuf,
        code: zeroize::Zeroizing<String>,
        tcti: &str,
    ) -> Res<()> {
        let args = offline::node_half::RestoreArgs {
            backup: file,
            tpm_device: tcti.into(),
            peer_address: Some("192.0.2.11:7445".parse().unwrap()),
            keep: Vec::new(),
            name: None,
            admin_key: admin_key(),
        };
        let mut code = Some(code);
        let launch = offline::Launch::in_process(controller_dir(data).unwrap(), false);
        offline::node_half::restore(
            data,
            &args,
            &mut || Ok(zeroize::Zeroizing::new("yes".to_owned())),
            &mut move || code.take().ok_or_else(|| "no more codes".into()),
            &launch,
        )
    }

    /// Q348 b, Q354 a (fails before the fix: `init` took the node's attestation key on the
    /// operator's word): `init` refuses when the TPM's endorsement certificate cannot be read,
    /// and writes no node; run again, it sets the node up.
    #[cfg(feature = "tpm")]
    #[test]
    fn init_refuses_when_the_endorsement_certificate_cannot_be_read() {
        let _tpm = TPM.blocking_lock();
        let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        test_boot(dir.path(), &tcti);
        let data = dir.path().join("torngat");
        let e = {
            let _read = node_key::EkReadAs::failed();
            init_with_tpm(&data, dir.path(), &tcti, vec![ek_ca()])
                .expect_err("a failed read refuses")
                .to_string()
        };
        assert!(e.contains("endorsement certificate"), "{e}");
        assert!(!data.join("node.json").exists(), "a node written");
        assert!(!data.join("join-token").exists(), "a join token written");
        // The read comes before the key: run again, with nothing to remove, it sets the node up.
        init_with_tpm(&data, dir.path(), &tcti, vec![ek_ca()]).unwrap();
    }

    /// Q348 b, Q354 a (fails before the fix: the restore took the node's attestation key on the
    /// operator's word): a restore onto an empty state directory refuses when the TPM's
    /// endorsement certificate cannot be read, and writes no node; run again, it restores.
    #[cfg(feature = "tpm")]
    #[test]
    fn a_restore_onto_a_new_machine_refuses_when_the_endorsement_certificate_cannot_be_read() {
        let _tpm = TPM.blocking_lock();
        let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        test_boot(dir.path(), &tcti);
        let old = dir.path().join("old");
        init_with_tpm(&old, dir.path(), &tcti, vec![ek_ca()]).unwrap();
        let (file, code) = backup_of(&old, dir.path());
        let new = dir.path().join("new");
        let e = {
            let _read = node_key::EkReadAs::failed();
            restore_with_tpm(&new, file.clone(), code.clone(), &tcti)
                .expect_err("a failed read refuses")
                .to_string()
        };
        assert!(e.contains("endorsement certificate"), "{e}");
        assert!(!new.join("node.json").exists(), "a node written");
        // The read comes before the key: run again, with nothing to remove, it restores.
        restore_with_tpm(&new, file, code, &tcti).unwrap();
    }

    /// `tpm-pin` (its `node_key::ek_pin`) refuses a failed read of the endorsement certificate,
    /// with none of `init`'s and `restore`'s advice to remove directories: it runs on a node that
    /// may be set up and working.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_pin_refuses_a_failed_read_without_advice_to_remove_anything() {
        let _read = node_key::EkReadAs::failed();
        let e = node_key::ek_pin("swtpm:host=127.0.0.1,port=1")
            .expect_err("a failed read refuses")
            .to_string();
        assert!(e.contains("cannot read the endorsement certificate"), "{e}");
        assert!(!e.contains("remove") && !e.contains("director"), "{e}");
    }

    /// Q348 b, Q354 a: a TPM that has no endorsement certificate is not refused. `init` sets the
    /// node up as before: its attestation key taken on the operator's word, its identity with no
    /// endorsement key, and the key proves its boot.
    #[cfg(feature = "tpm")]
    #[test]
    fn init_on_a_tpm_without_an_endorsement_certificate_takes_the_key_on_the_operator_s_word() {
        let _tpm = TPM.blocking_lock();
        let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let log = test_boot(dir.path(), &tcti);
        let data = dir.path().join("torngat");
        {
            let _read = node_key::EkReadAs::absent();
            init_with_tpm(&data, dir.path(), &tcti, vec![ek_ca()]).unwrap();
        }
        let ident = proves_its_boot(&data, &tcti, &log);
        assert_eq!(ident.ek_sha256, None);
    }

    #[test]
    fn the_join_endpoint_is_on_the_controller_host_of_node_json() {
        assert_eq!(with_port("10.0.0.1:7443", 7444).unwrap(), "10.0.0.1:7444");
        assert_eq!(with_port("ctl.example:7443", 9).unwrap(), "ctl.example:9");
        assert_eq!(with_port("[fd00::1]:7443", 7444).unwrap(), "[fd00::1]:7444");
        assert!(with_port("10.0.0.1", 7444).is_err());
        assert!(with_port(":7443", 7444).is_err());
    }

    /// The stop sequence ends with its own result, unless a second stop signal or the limit
    /// comes first, also when the sequence hangs.
    #[tokio::test(start_paused = true)]
    async fn a_second_signal_or_the_limit_ends_a_hanging_stop() {
        let limit = Duration::from_millis(400);
        let never = std::future::pending::<()>;
        assert_eq!(
            race_stop(async { 7 }, never(), limit).await,
            Stopped::Done(7)
        );
        // A stop that hangs: the second signal ends it, before the limit...
        let signal = tokio::time::sleep(Duration::from_millis(50));
        let start = tokio::time::Instant::now();
        let r = race_stop(never(), signal, limit).await;
        assert_eq!(r, Stopped::<()>::Signalled);
        assert_eq!(start.elapsed(), Duration::from_millis(50));
        // ...or, without one, the limit.
        let start = tokio::time::Instant::now();
        let r = race_stop(never(), never(), limit).await;
        assert_eq!(r, Stopped::<()>::TimedOut);
        assert_eq!(start.elapsed(), limit);
    }

    /// A second stop signal keeps what made the daemon stop: 0 for a requested stop, a failure
    /// (so `Restart=on-failure` restarts it) for a fault.
    #[test]
    fn a_second_signal_keeps_the_earlier_result() {
        let signalled = || Stopped::<Result<(), String>>::Signalled;
        assert!(stop_result(Ok(()), signalled()).is_ok());
        let err = stop_result(Err("agent stopped".into()), signalled()).unwrap_err();
        assert_eq!(err.to_string(), "agent stopped");
    }

    /// A stop signals the daemon only, which lets a running format end (a cut one leaves a header
    /// that is neither blank nor usable), and does not let systemd signal the tools itself.
    #[test]
    fn a_stop_signals_the_daemon_only() {
        let unit =
            include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngatd.service");
        let modes: Vec<_> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("KillMode="))
            .collect();
        assert_eq!(modes, ["mixed"]);
    }

    /// A node that does not run its guest paths (a controller without `compute` and without an
    /// instance included) constructs none: no QEMU runtime and no instance network (so no DHCP,
    /// metadata or console either); one that runs them, both. What the agent then does without
    /// them is tested with the agent (`crates/controller/tests/roles.rs`).
    #[test]
    fn a_node_without_compute_constructs_no_guest_path() {
        use torngat_agent::Runtime;
        let exe = Path::new("/usr/bin/torngatd");
        let (runtime, network) = guest_paths(false, exe);
        assert!(runtime.is_none() && network.is_none());
        assert!(!runtime.guests());
        let (runtime, network) = guest_paths(true, exe);
        assert!(runtime.is_some() && network.is_some());
        assert!(runtime.guests());
    }

    /// The agent's loop decides its guest paths before each start from the roles kept on disk and
    /// the instances the node keeps state of, read again each time: a node rebooted with an
    /// instance and never told its roles runs them, and drops them once its last instance is gone;
    /// told `compute`, it runs them again, and keeps them while an instance remains after
    /// `compute` is lost. The console logs are trimmed only while it runs them, and the instance
    /// network's tables emptied only while it does not, each stopped when the agent ends; the loop
    /// returns when the agent cannot be set up.
    #[tokio::test]
    async fn the_agent_starts_again_with_the_guest_paths_its_roles_and_instances_say() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use torngat_agent::Stopped;
        struct Trimming(Arc<AtomicUsize>);
        impl Drop for Trimming {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().to_path_buf();
        let instances = Arc::new(AtomicUsize::new(1));
        let trimming = Arc::new(AtomicUsize::new(0));
        let emptying = Arc::new(AtomicUsize::new(0));
        let empties = emptying.clone();
        let mut started = Vec::new();
        let roles = |r: &[torngat_api::node::Role]| {
            let r = torngat_api::node::NodeRoles::new(r.iter().copied().collect());
            torngat_agent::roles::write(&dir, &r).unwrap();
        };
        let trims = trimming.clone();
        let count = instances.clone();
        by_roles(
            Some(data.path()),
            || Ok(count.load(SeqCst)),
            move || {
                let trims = trims.clone();
                async move {
                    trims.fetch_add(1, SeqCst);
                    let _t = Trimming(trims);
                    std::future::pending::<()>().await;
                }
            },
            move || {
                let empties = empties.clone();
                async move {
                    empties.fetch_add(1, SeqCst);
                    let _e = Trimming(empties);
                    std::future::pending::<()>().await;
                }
            },
            |guests| {
                started.push(guests);
                let step = started.len();
                let trimming = trimming.clone();
                let emptying = emptying.clone();
                let instances = instances.clone();
                let roles = &roles;
                async move {
                    // The trimming runs with the guest paths, alone; not without them. The
                    // emptying the other way round.
                    let want = usize::from(guests);
                    for _ in 0..200 {
                        if trimming.load(SeqCst) == want && emptying.load(SeqCst) == 1 - want {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    assert_eq!(trimming.load(SeqCst), want, "start {step}");
                    assert_eq!(emptying.load(SeqCst), 1 - want, "start {step}");
                    match step {
                        // Its last instance gone.
                        1 => instances.store(0, SeqCst),
                        // Told `compute`.
                        2 => roles(&[torngat_api::node::Role::Compute]),
                        // `compute` lost, two instances on the node.
                        3 => {
                            roles(&[]);
                            instances.store(2, SeqCst);
                        }
                        _ => return Stopped::Setup,
                    }
                    Stopped::Roles
                }
            },
        )
        .await;
        assert_eq!(started, [true, false, true, true]);
        assert_eq!(trimming.load(SeqCst), 0, "trimming stopped with the agent");
        assert_eq!(emptying.load(SeqCst), 0, "emptying stopped with the agent");
    }

    /// Tables that cannot be emptied as the agent starts without its guest paths are tried again
    /// until they are; then no more.
    #[tokio::test]
    async fn the_tables_are_emptied_again_until_they_are() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Failing(Arc<AtomicUsize>);
        impl torngat_agent::net::Network for Failing {
            async fn apply(
                &mut self,
                _: &[torngat_api::compute::Instance],
                _: &torngat_api::network::NodeNetworks,
            ) -> bool {
                true
            }

            async fn clear(&mut self) -> Result<(), String> {
                match self.0.fetch_add(1, SeqCst) {
                    0 | 1 => Err("read-only".into()),
                    _ => Ok(()),
                }
            }
        }
        let tries = Arc::new(AtomicUsize::new(0));
        tokio::time::timeout(
            Duration::from_secs(10),
            until_emptied(Failing(tries.clone()), Duration::from_millis(10)),
        )
        .await
        .expect("emptied in the end");
        assert_eq!(tries.load(SeqCst), 3);
    }

    /// The agent's and the controller program's (#144 step 1, S1-6: each stops with
    /// [`STOP_LIMIT`]), with the servers' grace counted in it (#144 S2-6d): the seam's servers',
    /// then the store's two waits. And the serving program's, which systemd stops first (#144
    /// S2-6e): its own limit is within its unit's timeout, and its unit's timeout with the
    /// controller program's bounded parts within the agent's limit, whose stop may wait for
    /// `systemctl stop torngat-controller`, which is both.
    #[test]
    fn the_stop_fits_in_the_units_stop_timeout() {
        let parts = torngat_controller::STOP_GRACE
            + torngat_seam::bounds::CALL_WITHIN
            + torngat_store::RELEASE_TIMEOUT
            + torngat_store::CLOSE_TIMEOUT;
        assert!(parts < STOP_LIMIT, "{parts:?} past {STOP_LIMIT:?}");
        let timeout = |unit: &str| {
            unit.lines()
                .find_map(|l| l.strip_prefix("TimeoutStopSec="))
                .and_then(|v| v.strip_suffix('s'))
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs)
        };
        let serving = timeout(include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-serve.service"
        ));
        let serving = serving.expect("an explicit TimeoutStopSec in seconds");
        assert!(torngat_controller::STOP_GRACE < serve::STOP_LIMIT);
        assert!(serve::STOP_LIMIT + torngat_controller::STOP_GRACE < serving);
        assert!(serving + parts < STOP_LIMIT, "{serving:?} and {parts:?}");
        // What the texts say (the constant's, docs/ARCHITECTURE.md, docs/SECURITY-NOTES.md).
        assert_eq!(serving + parts, Duration::from_secs(99));
        // The scheduling program's, stopped before both (#144 S2-8c).
        let scheduling = timeout(include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-schedule.service"
        ));
        let scheduling = scheduling.expect("an explicit TimeoutStopSec in seconds");
        assert_eq!(scheduling + serving + parts, Duration::from_secs(109));
        // The operators' and the customers' program's, stopped before both too, beside the scheduling
        // program (#571): none of the three units names another, so no stop waits and the longest of
        // the three counts.
        let units = [
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-tenant.service"
            ),
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-schedule.service"
            ),
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-platform.service"
            ),
        ];
        let tenant = timeout(units[0]).expect("an explicit TimeoutStopSec in seconds");
        let platform = timeout(units[2]).expect("an explicit TimeoutStopSec in seconds");
        assert!(platform <= scheduling && serve::STOP_LIMIT < platform);
        // The formula program's stop comes after the customers' program's, its only client (#561). Its
        // unit for conditions has the same lines and does not name it
        // (`the_unit_for_conditions_is_the_first_but_for_its_name_and_its_view`): both stop at once.
        let formulas = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-formulas.service"
        );
        let order = "Before=torngat-controller-tenant.service";
        assert!(formulas.lines().any(|l| l == order), "{order}");
        let formulas = timeout(formulas).expect("an explicit TimeoutStopSec in seconds");
        assert!(tenant + formulas <= scheduling, "{tenant:?} {formulas:?}");
        // The program of the pages stops beside them (#558).
        let web =
            include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngat-web.service");
        let web = timeout(web).expect("an explicit TimeoutStopSec in seconds");
        assert!(web <= scheduling, "{web:?}");
        for (at, unit) in units.iter().enumerate() {
            for (_, other) in (["tenant", "schedule", "platform"].iter().enumerate())
                .filter(|(other, _)| *other != at)
            {
                let named = format!("torngat-controller-{other}.service");
                let names = |l: &str| !l.starts_with('#') && l.contains(&named);
                assert!(!unit.lines().any(names), "{named}");
            }
        }
        // With room for systemd's own time around the ones it kills (0.3 s measured).
        assert!(scheduling + serving + parts + Duration::from_secs(2) < STOP_LIMIT);
        for unit in [
            include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngatd.service"),
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
            ),
        ] {
            let timeout = unit
                .lines()
                .find_map(|l| l.strip_prefix("TimeoutStopSec="))
                .and_then(|v| v.strip_suffix('s'))
                .and_then(|v| v.parse::<u64>().ok());
            assert!(timeout.is_some(), "an explicit TimeoutStopSec in seconds");
            let timeout = timeout.unwrap();
            assert!(STOP_LIMIT + torngat_controller::STOP_GRACE < Duration::from_secs(timeout));
        }
    }

    /// S6-N2 (#144 S2-6d, Q410 b): the seam's socket directories are made by root steps of the
    /// controller program's unit, in a directory of root's (GNU `install -d` follows a link and
    /// changes its target: with the parent root's, only root can put one where a step works), in
    /// the order parent first, with the owner, group and mode the program checks before it binds
    /// (`torngat_seam::server::DIRECTORY_MODE`) and where the program binds on a node
    /// ([`seam_sockets::SEAM_DIR`]); no other command of the unit runs with full privileges; the
    /// sandbox lets it write in those four directories only; and the base image makes the users
    /// they name.
    #[test]
    fn the_seam_s_directories_are_made_by_root_in_a_directory_of_root_s() {
        let unit = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
        );
        let settings: Vec<&str> = unit
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        // Every command line, and those run with full privileges (`+`, `!`, `!!`, whatever the
        // other prefixes beside them).
        let commands: Vec<&str> = settings
            .iter()
            .filter(|l| l.starts_with("Exec"))
            .filter_map(|l| l.split_once('=').map(|(_, v)| v.trim()))
            .collect();
        let privileged: Vec<&str> = commands
            .iter()
            .filter(|c| {
                let prefix: String = c.chars().take_while(|c| "-@:+!|".contains(*c)).collect();
                prefix.contains(['+', '!'])
            })
            .copied()
            .collect();
        let dir = seam_sockets::SEAM_DIR;
        let mode = format!("{:o}", torngat_seam::server::DIRECTORY_MODE);
        // Each of the group of the one user its socket admits
        // (`the_controller_program_admits_the_scheduling_user_on_its_scheduling_socket`), so that
        // the serving program's user cannot open the scheduling caller's directory (#144 S2-8c).
        let child = |name: &str, group: &str| {
            format!("+/usr/bin/install -d -m {mode} -o torngat-controller -g {group} {dir}/{name}")
        };
        assert_eq!(
            privileged,
            [
                format!("+/usr/bin/install -d -m 0755 -o root -g root {dir}"),
                child(seam_sockets::SERVE, "torngat-serving"),
                child(seam_sockets::SCHEDULE, "torngat-scheduling"),
                child(seam_sockets::PLATFORM, "torngat-platform"),
                // `-`: without that user alone this step fails, and the controller program starts
                // without that socket.
                format!("-{}", child(seam_sockets::TENANT, "torngat-tenant")),
                // The operators' and the customers' program's own (#571): their units have no root step.
                format!(
                    "+/usr/bin/install -d -m {mode} -o torngat-platform -g torngat-serving {dir}/uploads-platform"
                ),
                format!(
                    "-+/usr/bin/install -d -m {mode} -o torngat-tenant -g torngat-serving {dir}/{}",
                    seam_sockets::TENANT_UPLOADS
                ),
                // The formula program's (#561), likewise, in `/run`, which is root's too.
                format!(
                    "-+/usr/bin/install -d -m {mode} -o torngat-formulas -g torngat-tenant /run/torngat-formulas"
                ),
                // That of its second unit, for conditions (#559), of that unit's own user.
                format!(
                    "-+/usr/bin/install -d -m {mode} -o torngat-formulas-conditions -g torngat-tenant /run/torngat-formulas-conditions"
                ),
            ],
            "the root steps"
        );
        assert_eq!(mode, "2750");
        let writable: Vec<&str> = settings
            .iter()
            .filter_map(|l| l.strip_prefix("ReadWritePaths="))
            .collect();
        // `-`: systemd makes the unit's mount namespace for the root steps too, before they made
        // the directories; a path that must be there fails the first start of each boot (status
        // 226, measured on systemd 257). ExecStart= gets the namespace again, with both there.
        assert_eq!(
            writable,
            [format!(
                "-{dir}/{} -{dir}/{} -{dir}/{} -{dir}/{}",
                seam_sockets::SERVE,
                seam_sockets::SCHEDULE,
                seam_sockets::PLATFORM,
                seam_sockets::TENANT
            )]
        );
        assert!(settings.contains(&"ProtectSystem=strict"));
        // /run read-only but for those four: strict alone leaves it writable once a setting such as
        // ProtectProc= or ProtectControlGroups= mounts it again (measured on systemd 257).
        assert!(settings.contains(&"ReadOnlyPaths=/run"));
        assert!(settings.contains(&"User=torngat-controller"));
        // The users the steps name, made by the base image.
        let users = include_str!("../../../image/mkosi.extra/usr/lib/sysusers.d/torngat.conf");
        for user in [
            "torngat-serving",
            "torngat-scheduling",
            "torngat-platform",
            "torngat-tenant",
            "torngat-formulas",
            "torngat-formulas-conditions",
            "torngat-web",
            "torngat-controller",
        ] {
            assert!(
                users.lines().any(|l| l.starts_with(&format!("u! {user} "))),
                "{user} in sysusers.d"
            );
        }
    }

    /// The store's two waits at its stop fit in [`STOP_LIMIT`] after the servers' grace (issue
    /// 397), so that a slow close is reported by the store and not cut short.
    #[test]
    fn the_stores_shutdown_waits_fit_in_the_stop_limit() {
        let store = torngat_store::RELEASE_TIMEOUT + torngat_store::CLOSE_TIMEOUT;
        assert!(torngat_controller::STOP_GRACE + store < STOP_LIMIT);
    }

    /// `torngatd tenant ARGS`'s listener for the network, or the parse error.
    fn api_listener(args: &[&str]) -> Result<SocketAddr, String> {
        let cli = Cli::try_parse_from(["torngatd", "tenant"].iter().chain(args))
            .map_err(|e| e.to_string())?;
        let Cmd::Tenant { api_tls, .. } = cli.cmd else {
            unreachable!()
        };
        Ok(api_tls)
    }

    /// The network listener's default is every address (it followed `serve --control` while the
    /// serving program had it, #571).
    #[test]
    fn the_api_listens_with_tls_by_default_on_the_network() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        // As the unit runs it: no flag.
        assert_eq!(api_listener(&[]), Ok(addr("0.0.0.0:8443")));
        assert!(api_listener(&["--control", "192.0.2.10:7443"]).is_err());
        assert_eq!(
            api_listener(&["--api-tls", "[fd00::1]:9443"]),
            Ok(addr("[fd00::1]:9443"))
        );
        // It has no other: the one on loopback was for administrators' keys, which it refuses.
        assert!(api_listener(&["--api", "127.0.0.1:8080"]).is_err());
        // The network listener cannot be turned off: an address, nothing else.
        for v in ["off", "OFF", "8443", ""] {
            assert!(api_listener(&["--api-tls", v]).is_err(), "{v:?}");
        }
    }

    /// #571: a drop-in from before the customers' API had a program of its own does not lose the
    /// address its operator chose without a word: `serve` refuses the flag, whatever its value, and
    /// says where it goes. Its `--help` does not show the flag.
    #[test]
    fn a_flag_of_the_customers_listeners_stops_the_serving_program_with_its_new_place() {
        let flag = tenant::FLAG;
        for value in ["192.0.2.10:8443", "127.0.0.1:8080", "x"] {
            let given = Cli::try_parse_from(["torngatd", "serve", flag, value]);
            let e = given.err().expect(flag).to_string();
            for says in [flag, "torngat-controller-tenant.service", "drop-in"] {
                assert!(e.contains(says), "{flag} {value}: {e}");
            }
        }
        let cli = <Cli as clap::CommandFactory>::command();
        let serve = cli.find_subcommand("serve").unwrap();
        let moved = serve
            .get_arguments()
            .filter(|a| format!("--{}", a.get_long().unwrap()) == flag);
        assert_eq!(moved.filter(|a| a.is_hide_set()).count(), 1);
    }

    /// #571: the same of the operators' listeners' two flags, which have moved to `torngatd platform`.
    #[test]
    fn a_flag_of_the_operators_listeners_stops_the_serving_program_with_its_new_place() {
        let cli = <Cli as clap::CommandFactory>::command();
        let serve = cli.find_subcommand("serve").unwrap();
        for flag in ["--platform-api", "--platform-api-tls"] {
            for value in ["192.0.2.10:8444", "127.0.0.1:8081", "x"] {
                let given = Cli::try_parse_from(["torngatd", "serve", flag, value]);
                let e = given.err().expect(flag).to_string();
                for says in [flag, "torngat-controller-platform.service", "drop-in"] {
                    assert!(e.contains(says), "{flag} {value}: {e}");
                }
            }
            let moved = serve
                .get_arguments()
                .filter(|a| format!("--{}", a.get_long().unwrap()) == flag);
            assert_eq!(moved.filter(|a| a.is_hide_set()).count(), 1);
        }
    }

    /// `torngatd serve`, `torngatd platform` and `torngatd tenant` have no flag that serves an API
    /// without TLS: their flags are these, the addresses of their listeners among them, all with TLS
    /// (`serve` refuses the API's, which are the two programs'). A flag added is looked at here.
    #[test]
    fn serve_has_no_flag_for_an_api_without_tls() {
        let cli = <Cli as clap::CommandFactory>::command();
        let flags = |program| -> Vec<&str> {
            let program = cli.find_subcommand(program).unwrap();
            program
                .get_arguments()
                .map(|a| a.get_id().as_str())
                .collect()
        };
        let of_a_node = [
            "data",
            "api_tls",
            "api_browsers",
            "sites",
            "with_parent",
            "seam_dir",
        ];
        // Only in a build for tests, which is none that is released.
        let for_tests: &[&str] = if cfg!(feature = "test-util") {
            &["providers_at"]
        } else {
            &[]
        };
        assert_eq!(flags("tenant"), [&of_a_node[..], for_tests].concat());
        let operators = [
            "data",
            "platform_api",
            "platform_api_tls",
            "with_parent",
            "seam_dir",
        ];
        assert_eq!(flags("platform"), operators);
        let flags = flags("serve");
        let want = [
            "data",
            "api_tls",
            "platform_api",
            "platform_api_tls",
            "control",
            "join",
            "with_parent",
            "seam_dir",
        ];
        assert_eq!(flags, want);
    }

    /// Where browsers are served, and what the operator gives for it: every address at port 8446, and
    /// `/etc/torngat`, unless a drop-in says otherwise.
    #[test]
    fn browsers_have_a_listener_of_their_own() {
        let given = |args: &[&str]| {
            let cli = Cli::try_parse_from([&["torngatd", "tenant"], args].concat()).ok()?;
            let Cmd::Tenant {
                api_browsers,
                sites,
                ..
            } = cli.cmd
            else {
                unreachable!()
            };
            Some((api_browsers.to_string(), sites.display().to_string()))
        };
        let of = |at: &str, dir: &str| Some((at.to_owned(), dir.to_owned()));
        assert_eq!(given(&[]), of("0.0.0.0:8446", "/etc/torngat"));
        let own = ["--api-browsers", "192.0.2.11:443", "--sites", "/srv/sites"];
        assert_eq!(given(&own), of("192.0.2.11:443", "/srv/sites"));
        for v in ["off", "8446", ""] {
            assert_eq!(given(&["--api-browsers", v]), None, "{v:?}");
        }
    }

    /// G1: `run` warns when the API's network listener does not take the address the other
    /// controllers send the administrator to (this controller's peer address, port 8443); not
    /// when it does, by that address or every address that includes it, nor without a record.
    #[test]
    fn a_network_api_listener_off_the_peer_address_is_warned_about() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let peer = Some(addr("192.0.2.10:7444"));
        for ok in ["192.0.2.10:8443", "0.0.0.0:8443", "[::]:8443"] {
            assert_eq!(api_tls_warning(addr(ok), peer), None, "{ok}");
        }
        for bad in [
            "192.0.2.11:8443",
            "192.0.2.10:9443",
            "0.0.0.0:9443",
            "127.0.0.1:8443",
            "[fd00::1]:8443",
        ] {
            let w = api_tls_warning(addr(bad), peer);
            assert!(
                w.as_deref()
                    .is_some_and(|w| w.contains(bad) && w.contains("192.0.2.10:8443")),
                "{bad}: {w:?}"
            );
        }
        // An IPv6 peer address: 0.0.0.0 does not take it.
        let v6 = Some(addr("[fd00::10]:7444"));
        assert_eq!(api_tls_warning(addr("[fd00::10]:8443"), v6), None);
        assert_eq!(api_tls_warning(addr("[::]:8443"), v6), None);
        assert!(api_tls_warning(addr("0.0.0.0:8443"), v6).is_some());
        // No record with an address: nobody is sent here.
        assert_eq!(api_tls_warning(addr("127.0.0.1:9443"), None), None);
        // The operators' (#571), at its own port.
        assert_eq!(
            platform_api_tls_warning(addr("192.0.2.10:8444"), peer),
            None
        );
        for bad in ["192.0.2.10:8443", "192.0.2.11:8444"] {
            let w = platform_api_tls_warning(addr(bad), peer).unwrap();
            assert!(w.contains(bad) && w.contains("192.0.2.10:8444"), "{w}");
        }
        assert_eq!(platform_api_tls_warning(addr("127.0.0.1:1"), None), None);
    }

    /// #571, Q573 a: the operators' network address, where none is given: the peer address at 8444.
    #[test]
    fn the_operators_network_address_is_the_peer_address_by_default() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            platform_address(addr("[fd00::1]:7445")),
            addr("[fd00::1]:8444")
        );
    }

    /// #571: the operators' loopback listener, which has no refusal limit, is refused on any other address
    /// (the TLS form of the old check that plain HTTP stays on loopback).
    #[test]
    fn the_operators_loopback_flag_takes_a_loopback_address_only() {
        let given = |args: &[&str]| {
            let args = ["torngatd", "platform"].iter().chain(args);
            match Cli::try_parse_from(args).map_err(|e| e.to_string())?.cmd {
                Cmd::Platform {
                    platform_api,
                    platform_api_tls,
                    ..
                } => Ok::<_, String>((platform_api, platform_api_tls)),
                _ => unreachable!(),
            }
        };
        let lo = "127.0.0.1:8081".parse().unwrap();
        assert_eq!(given(&[]), Ok((lo, None)));
        for a in ["127.0.0.2:9000", "[::1]:8081"] {
            assert_eq!(given(&["--platform-api", a]).unwrap().0, a.parse().unwrap());
        }
        let network = Some("192.0.2.10:8444".parse().unwrap());
        assert_eq!(
            given(&["--platform-api-tls", "192.0.2.10:8444"]),
            Ok((lo, network))
        );
        for bad in ["192.0.2.10:8081", "0.0.0.0:8081", "[::]:0"] {
            let e = given(&["--platform-api", bad]).unwrap_err();
            assert!(e.contains("not a loopback address"), "{bad}: {e}");
        }
        // The IPv4-mapped form of loopback too, with what to write.
        let e = given(&["--platform-api", "[::ffff:127.0.0.1]:8081"]).unwrap_err();
        assert!(e.contains("IPv4-mapped"), "{e}");
        assert!(e.contains("127.0.0.1:8081"), "{e}");
        assert!(given(&["--platform-api-tls", "off"]).is_err());
    }

    /// Case 19 (PR 8b): `run` warns when the join endpoint does not take the address the other
    /// controllers pass joins on to (this controller's peer address, port 7444); not when it
    /// does (the default, every address, included), nor without a record.
    #[test]
    fn a_join_endpoint_off_the_peer_address_is_warned_about() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let peer = Some(addr("192.0.2.10:7445"));
        for ok in ["192.0.2.10:7444", "0.0.0.0:7444", "[::]:7444"] {
            assert_eq!(join_warning(addr(ok), peer), None, "{ok}");
        }
        for bad in [
            "192.0.2.11:7444",
            "192.0.2.10:9444",
            "0.0.0.0:9444",
            "127.0.0.1:7444",
            "[fd00::1]:7444",
        ] {
            let w = join_warning(addr(bad), peer);
            assert!(
                w.as_deref()
                    .is_some_and(|w| w.contains(bad) && w.contains("192.0.2.10:7444")),
                "{bad}: {w:?}"
            );
        }
        let v6 = Some(addr("[fd00::10]:7445"));
        assert_eq!(join_warning(addr("[fd00::10]:7444"), v6), None);
        assert!(join_warning(addr("0.0.0.0:7444"), v6).is_some());
        assert_eq!(join_warning(addr("127.0.0.1:9444"), None), None);
        // The default of `serve --join`.
        let cli = Cli::try_parse_from(["torngatd", "serve"]).unwrap();
        let Cmd::Serve { join, .. } = cli.cmd else {
            unreachable!()
        };
        assert_eq!(join_warning(join, peer), None);
    }

    /// `torngatd renew --controller HOST` asks HOST's join endpoint (the leader, so that a
    /// renewal is counted under the node's own address); without it, the host of the controller
    /// address the node uses, at the join port.
    #[test]
    fn renew_asks_the_controller_it_is_given() {
        assert_eq!(
            renew_address(None, "10.0.0.1:7443", 7444).unwrap(),
            "10.0.0.1:7444"
        );
        assert_eq!(
            renew_address(Some("10.0.0.2"), "10.0.0.1:7443", 7444).unwrap(),
            "10.0.0.2:7444"
        );
        assert_eq!(
            renew_address(Some("fd00::2"), "10.0.0.1:7443", 9444).unwrap(),
            "[fd00::2]:9444"
        );
        assert_eq!(
            renew_address(Some("ctl-2.example"), "10.0.0.1:7443", 7444).unwrap(),
            "ctl-2.example:7444"
        );
        // A port belongs in --join-port.
        assert!(renew_address(Some("10.0.0.2:7444"), "10.0.0.1:7443", 7444).is_err());
        let cli = Cli::try_parse_from([
            "torngatd",
            "renew",
            "--token-file",
            "t",
            "--controller",
            "10.0.0.2",
        ])
        .unwrap();
        let Cmd::Renew { controller, .. } = cli.cmd else {
            unreachable!()
        };
        assert_eq!(controller.as_deref(), Some("10.0.0.2"));
    }

    /// The platform key at a controller's start: the file must hold the key the store records;
    /// without a record only the single voter of its store makes one (`None`: make it), and a
    /// voter of several refuses (it never makes the cluster's key).
    #[test]
    fn only_the_single_voter_makes_the_platform_key() {
        use torngat_controller::volume_keys::PlatformKeyRecord;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("platform.key");
        let record = |k: &torngat_keys::PlatformKey| PlatformKeyRecord {
            id: k.id().to_owned(),
        };
        // No file, no record.
        assert!(platform_key_at_start(None, &path, true).unwrap().is_none());
        let e = platform_key_at_start(None, &path, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("only the single voter"), "{e}");
        let key = torngat_keys::PlatformKey::generate().unwrap();
        // A record, no file.
        let e = platform_key_at_start(Some(&record(&key)), &path, true)
            .unwrap_err()
            .to_string();
        assert!(e.contains("is missing"), "{e}");
        key.save(&path).unwrap();
        for only in [true, false] {
            let got = platform_key_at_start(Some(&record(&key)), &path, only)
                .unwrap()
                .unwrap();
            assert_eq!(got.id(), key.id());
        }
        // Another key's record.
        let other = torngat_keys::PlatformKey::generate().unwrap();
        let e = platform_key_at_start(Some(&record(&other)), &path, true)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not the platform key the store records"), "{e}");
        // A file and no record: still only the single voter (a crash between file and record).
        assert!(platform_key_at_start(None, &path, true).unwrap().is_none());
        assert!(platform_key_at_start(None, &path, false).is_err());
    }

    /// The address a node's own agent is configured with (tried after its own endpoint and its
    /// list of controllers): the `controller` address of its `node.json` whatever its role (a
    /// voter that was a plain node keeps it); without one, a controller's own endpoint (loopback
    /// when it listens on all), and a plain node's (a former first controller that left) the
    /// first other controller of its list; refused without either.
    #[test]
    fn a_nodes_agent_dials_its_controller_address_then_its_own() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = |role, controller: Option<&str>| NodeConfig {
            role,
            name: Name::new("n1").unwrap(),
            controller: controller.map(str::to_owned),
            key: KeyConfig::default(),
            member: None,
            cleared_member: None,
        };
        let all: SocketAddr = "0.0.0.0:7443".parse().unwrap();
        let one: SocketAddr = "192.0.2.9:7443".parse().unwrap();
        for role in [Role::Agent, Role::Controller] {
            assert_eq!(
                controller_url(&cfg(role, Some("192.0.2.1:7443")), d, all).unwrap(),
                "https://192.0.2.1:7443"
            );
        }
        assert_eq!(
            controller_url(&cfg(Role::Controller, None), d, all).unwrap(),
            "https://127.0.0.1:7443"
        );
        assert_eq!(
            controller_url(&cfg(Role::Controller, None), d, one).unwrap(),
            "https://192.0.2.9:7443"
        );
        assert!(controller_url(&cfg(Role::Agent, None), d, all).is_err());
        // A list that names this node only: still refused. One that names another: that one.
        crate::member::tests::list(d, &[("n1", 1, 9)]);
        assert!(controller_url(&cfg(Role::Agent, None), d, all).is_err());
        crate::member::tests::list(d, &[("n1", 1, 9), ("n2", 2, 10)]);
        assert_eq!(
            controller_url(&cfg(Role::Agent, None), d, all).unwrap(),
            "https://192.0.2.10:7443"
        );
        // With that list kept: the address of `node.json` first, and a controller's own endpoint.
        assert_eq!(
            controller_url(&cfg(Role::Agent, Some("192.0.2.1:7443")), d, all).unwrap(),
            "https://192.0.2.1:7443"
        );
        assert_eq!(
            controller_url(&cfg(Role::Controller, None), d, one).unwrap(),
            "https://192.0.2.9:7443"
        );
    }

    /// `set-controller` rewrites the controller address of `node.json` (and nothing else of it),
    /// removes the list of controllers and keeps the fence; refused while torngatd runs on the
    /// directory, and for an address that is not `host:port`, changing nothing.
    #[test]
    fn set_controller_rewrites_the_address_and_forgets_the_list() {
        let data = tempfile::tempdir().unwrap();
        let cfg = NodeConfig {
            role: Role::Agent,
            name: Name::new("n1").unwrap(),
            controller: Some("192.0.2.1:7443".into()),
            key: KeyConfig::default(),
            member: None,
            cleared_member: None,
        };
        let node_json = data.path().join("node.json");
        std::fs::write(&node_json, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let list = data.path().join(torngat_agent::controllers::LIST_FILE);
        let fence = data.path().join(torngat_agent::controllers::FENCE_FILE);
        std::fs::write(&list, b"{}").unwrap();
        std::fs::write(&fence, b"{}").unwrap();
        let before = std::fs::read(&node_json).unwrap();
        {
            let _running = hold_state(data.path()).unwrap();
            assert!(set_controller(data.path(), "192.0.2.9:7443").is_err());
        }
        for bad in [
            "192.0.2.9",
            ":7443",
            "https://192.0.2.9:7443",
            "192.0.2.9:http",
        ] {
            assert!(set_controller(data.path(), bad).is_err(), "{bad}");
        }
        assert_eq!(std::fs::read(&node_json).unwrap(), before);
        assert!(list.exists());
        set_controller(data.path(), "ctl.example:7443").unwrap();
        let after = node_config(data.path()).unwrap();
        assert_eq!(after.controller.as_deref(), Some("ctl.example:7443"));
        assert_eq!(
            serde_json::to_value(NodeConfig {
                controller: cfg.controller.clone(),
                ..after
            })
            .unwrap(),
            serde_json::to_value(&cfg).unwrap()
        );
        assert!(!list.exists());
        assert!(fence.exists());
        // Again, with no list: done the same.
        set_controller(data.path(), "192.0.2.9:7443").unwrap();
        assert_eq!(
            node_config(data.path()).unwrap().controller.as_deref(),
            Some("192.0.2.9:7443")
        );
    }

    /// `set-controller` removes the list of controllers before it writes `node.json` (#250): a run
    /// cut between the two leaves the old address with no list, which dials that address alone and
    /// can be run again; the other order could leave the new address behind a list it cannot
    /// reach. The write of `node.json` is made to fail (its temporary name taken by a directory).
    #[test]
    fn set_controller_removes_the_list_before_it_writes_node_json() {
        let data = tempfile::tempdir().unwrap();
        let cfg = NodeConfig {
            role: Role::Agent,
            name: Name::new("n1").unwrap(),
            controller: Some("192.0.2.1:7443".into()),
            key: KeyConfig::default(),
            member: None,
            cleared_member: None,
        };
        let node_json = data.path().join("node.json");
        std::fs::write(&node_json, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let list = data.path().join(torngat_agent::controllers::LIST_FILE);
        std::fs::write(&list, b"{}").unwrap();
        let before = std::fs::read(&node_json).unwrap();
        let tmp = data.path().join("node.json.tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(set_controller(data.path(), "192.0.2.9:7443").is_err());
        assert!(!list.exists());
        assert_eq!(std::fs::read(&node_json).unwrap(), before);
        // Run again once the write can be made: done.
        std::fs::remove_dir(&tmp).unwrap();
        set_controller(data.path(), "192.0.2.9:7443").unwrap();
        assert_eq!(
            node_config(data.path()).unwrap().controller.as_deref(),
            Some("192.0.2.9:7443")
        );
    }

    /// A node's state directory (`torngat` in a temporary directory) and its controller's beside
    /// it (`torngat-controller`), as the offline commands find them (#144 step 1, S1-6).
    struct Split {
        _dir: tempfile::TempDir,
        node: PathBuf,
        controller: PathBuf,
    }

    impl Split {
        fn path(&self) -> &Path {
            &self.node
        }

        fn controller(&self) -> &Path {
            &self.controller
        }
    }

    fn split() -> Split {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("torngat");
        private_dir(&node).unwrap();
        let controller = controller_dir(&node).unwrap();
        private_dir(&controller).unwrap();
        Split {
            _dir: dir,
            node,
            controller,
        }
    }

    /// [`controller_data`] in `s`: `node.json` in the node's directory, the rest in the
    /// controller's.
    async fn controller_data_split(
        s: &Split,
        by: torngat_store::NodeId,
        voters: &[torngat_store::NodeId],
    ) {
        controller_data_as(s.controller(), by, voters).await;
        std::fs::rename(s.controller().join("node.json"), s.path().join("node.json")).unwrap();
    }

    /// A controller's data in `data`: its store initialized with the voters `voters` (it is
    /// member 1), its cluster uid, and `node.json`. No admin token digest.
    async fn controller_data(data: &Path, voters: &[torngat_store::NodeId]) {
        controller_data_as(data, 1, voters).await;
    }

    /// [`controller_data`], its store initialized by Raft id `by` (which must be among
    /// `voters`), while `node.json` names member 1.
    async fn controller_data_as(
        data: &Path,
        by: torngat_store::NodeId,
        voters: &[torngat_store::NodeId],
    ) {
        let dir = member::store_dir(data);
        private_dir(&dir).unwrap();
        let uid = torngat_store::ClusterUid::from_bytes(torngat_pki::random().unwrap());
        uid.create(&dir).unwrap();
        let s = torngat_store::Store::open(
            &dir,
            by,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.initialize(
            voters
                .iter()
                .map(|id| (*id, torngat_store::Node::default()))
                .collect(),
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        let cfg = NodeConfig {
            role: Role::Controller,
            name: Name::new("c1").unwrap(),
            controller: None,
            key: KeyConfig::default(),
            member: Some(member::MemberConfig::controller(
                torngat_members::FIRST_ID,
                uid,
            )),
            cleared_member: None,
        };
        std::fs::write(data.join("node.json"), serde_json::to_vec(&cfg).unwrap()).unwrap();
    }

    /// #144 7d-2, Q206 b: the agent of a controller and of a standby is told it is a member of the
    /// store (so it dials no voter for its stream); a controller's also gets its own endpoint; a
    /// node with no member section is neither.
    #[test]
    fn the_agent_of_a_controller_or_a_standby_takes_its_stream_from_the_leader() {
        use torngat_api::node::MemberKind;
        let uid = torngat_store::ClusterUid::from_bytes([7; 16]);
        let control: SocketAddr = "0.0.0.0:7443".parse().unwrap();
        let node = |role, member| NodeConfig {
            role,
            name: Name::new("n1").unwrap(),
            controller: Some("192.0.2.1:7443".into()),
            key: KeyConfig::default(),
            member,
            cleared_member: None,
        };
        let follow = || torngat_agent::controllers::Follow {
            node: "n1".into(),
            dir: std::path::PathBuf::from("/nonexistent"),
            own: None,
            loopback: false,
            member: false,
            speaks: torngat_agent::controllers::Speaks::THIS_RELEASE,
        };
        let standby = member::MemberConfig {
            kind: MemberKind::NonVoting,
            ..member::MemberConfig::controller(2, uid)
        };
        let cases = [
            (
                node(
                    Role::Controller,
                    Some(member::MemberConfig::controller(1, uid)),
                ),
                true,
                true,
            ),
            (node(Role::Agent, Some(standby)), true, false),
            (node(Role::Agent, None), false, false),
        ];
        for (cfg, member, own) in cases {
            let mut f = follow();
            follow_as_member(&mut f, &cfg, control).unwrap();
            assert_eq!(f.member, member, "{cfg:?}");
            assert_eq!(f.own.is_some(), own, "{cfg:?}");
        }
    }

    /// #181: a controller does not start on a store holding a node identity without a node id
    /// (made by an earlier release), and says why; a store whose identities all have one, or
    /// none, starts. `start_services` checks the store's identities before it serves anything
    /// (in its keys' half, before it reads the platform key; the keys' half runs before the serving
    /// half: `the_serving_half_takes_a_handle_and_no_store`), and `recover-store` checks them too
    /// (its own test,
    /// `recover_store_refuses_an_identity_without_a_node_uid`).
    #[test]
    fn a_store_with_an_identity_without_a_node_uid_is_refused_at_start() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let issued = ca
            .issue_node(&torngat_api::Name::new("n1").unwrap())
            .unwrap();
        let with = issued
            .identity(torngat_pki::KeyStorage::File, uuid::Uuid::now_v7())
            .unwrap();
        let mut without = with.clone();
        without.node_uid = None;
        let (with, without) = (
            serde_json::to_vec(&with).unwrap(),
            serde_json::to_vec(&without).unwrap(),
        );
        let what = "this controller's store";
        check_node_uids([], what).unwrap();
        check_node_uids([with.as_slice(), b"not json".as_slice()], what).unwrap();
        let e = check_node_uids([with.as_slice(), without.as_slice()], what)
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "this controller's store holds a node identity without a node id: it was made by an \
             earlier version; set the cluster up again"
        );
        // Where it is checked.
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
        )
        .unwrap();
        let start = item(code_of(&text), "\nasync fn start_keys_side(");
        let checked = start.find("check_node_uids(");
        let served = start.find("keys::platform_key()");
        assert!(
            checked.is_some() && served.is_some() && checked < served,
            "start_services checks the identities before anything else"
        );
    }

    /// The non-test code of a source file: what comes before its test module, if it has one.
    fn code_of(text: &str) -> &str {
        text.split("#[cfg(test)]\nmod tests").next().unwrap_or(text)
    }

    /// The text of the item of this file that starts at `start` (a top-level `fn`), up to its
    /// closing brace: under rustfmt, the first `}` at column 0 after it. Names in comments and
    /// strings inside it still match a scan.
    fn item<'a>(code: &'a str, start: &str) -> &'a str {
        let from = code.find(start);
        assert!(from.is_some(), "{start} not found");
        let rest = &code[from.unwrap() + start.len()..];
        &rest[..rest.find("\n}").unwrap_or(rest.len())]
    }

    #[test]
    fn an_item_ends_at_its_closing_brace() {
        for next in [
            "pub fn",
            "pub async fn",
            "const",
            "static",
            "type",
            "mod",
            "pub(crate) async fn",
            "#[cfg(test)]\nmod",
        ] {
            let code = format!(
                "\nfn one() {{\n    if a {{\n        b\n    }}\n}}\n{next} two {{\n    c\n}}"
            );
            assert_eq!(
                item(&code, "\nfn one("),
                ") {\n    if a {\n        b\n    }",
                "{next}"
            );
        }
    }

    /// The order a controller member goes through before it may vote: its role is written as the
    /// controller's in `node.json` (`member::switch`,
    /// `a_controller_member_switches_to_the_controllers_role_once_it_holds_the_keys`), then the
    /// agent's `hello` says so to the controller program (`services`, from that role alone), and
    /// only a program told so runs `run_controller`, whose `start_services` alone reports that the
    /// node runs the controller's services (#144 step 1, S1-6: the program's report, which the
    /// agent puts in `status.runs_controller`, and nothing else does), which the leader requires
    /// before it makes the member a voter (`may_promote`,
    /// `a_ready_controller_is_made_a_voter_under_the_checks_and_can_lead`). This pins the middle
    /// links: nothing else in this program sets that report. Since #144 S2-6e the report is made
    /// by `follow_serving`, on the serving program's word (Q521 a), started by the keys' side's
    /// start of its tasks (`KeysSide::run`), which `start_services` alone calls.
    #[test]
    fn only_a_node_whose_role_is_the_controller_s_reports_that_it_runs_its_services() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut sets, mut says) = (Vec::new(), Vec::new());
        let mut dirs = vec![src.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.extend([p]);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let code = code_of(&text);
                    let n = code.matches("set_runs_controller(").count();
                    sets.extend(std::iter::repeat_n(p.clone(), n));
                    let n = code.matches(".services(true)").count();
                    says.extend(std::iter::repeat_n(p.clone(), n));
                }
            }
        }
        // Set by the agent alone: from the program's report, and off once the report is stale.
        let agent_side = src.join("agent_side.rs");
        assert_eq!(
            sets,
            [agent_side.clone(), agent_side.clone()],
            "the agent's"
        );
        let text = std::fs::read_to_string(&agent_side).unwrap();
        assert!(text.contains("set_runs_controller(r.services == Some(true))"));
        assert!(text.contains("services: cfg.role == Role::Controller,"));
        // The report says so from `start_services` alone: its keys' side's tasks, which only
        // `start_services` starts.
        assert_eq!(says, [src.join("main.rs")], "said only in main.rs, once");
        let text = std::fs::read_to_string(src.join("main.rs")).unwrap();
        let code = code_of(&text);
        let keys = item(code, "\nimpl KeysSide {");
        assert!(keys.contains("tokio::spawn(follow_serving("));
        assert_eq!(code.matches("follow_serving(").count(), 2, "one call");
        let follow = item(code, "\nasync fn follow_serving(");
        let at = |s: &str| follow.find(s).expect(s);
        assert!(at("if on {") < at("reports.services(true)"));
        assert!(at("reports.services(true)") < at("} else {"));
        let start = item(code, "\nasync fn start_services(");
        assert!(start.contains("let serves = seam.serving.0.serving();"));
        assert!(start.contains("keys.run(serves, desk, reports, data, seam.serve())"));
        assert_eq!(code.matches(".run(serves, desk, reports,").count(), 1);
        // `start_services` is called by `run_controller` alone.
        let calls = code.matches("start_services(").count();
        let defined = code.matches("fn start_services(").count();
        let by_controller = item(code, "\nasync fn run_controller(")
            .matches("start_services(")
            .count();
        assert_eq!((defined, calls - defined), (1, by_controller));
        assert!(by_controller >= 1);
        // `run_controller` is called by the program alone, once its `hello` says `services`.
        assert_eq!(
            code.matches("run_controller(").count(),
            1,
            "its definition, in main.rs"
        );
        let text = std::fs::read_to_string(src.join("program.rs")).unwrap();
        let program = code_of(&text);
        assert_eq!(program.matches("run_controller(").count(), 1, "one call");
        let services = program.find("if m.services \u{7b}").unwrap();
        let to_controller = program.find("run_controller(").unwrap();
        assert!(services < to_controller);
    }

    /// The non-test code of the serving program's `file` (`serve.rs`).
    fn serve_code() -> String {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = std::fs::read_to_string(src.join("serve.rs")).unwrap();
        code_of(&text).to_owned()
    }

    /// #144 8d, Q91 a: the follower half of `Current` is recorded on every member that does not
    /// lead. Since #144 S2-6e the serving program records it, through its client (the controller
    /// program's read index), for the `Current` its node index has, and since #571 each of the API's
    /// two programs for its API's: the operators' in both modes. A scan of the source, not a proof
    /// (the recorder itself: `torngat_members::leader`'s tests and `torngat_peer`'s
    /// `a_follower_is_fresh_only_while_it_applies_the_leaders_read_index`).
    #[test]
    fn every_member_that_does_not_lead_records_its_follower_half() {
        let code = serve_code();
        let services = item(&code, "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        let source = at("serving.current.read_from(Arc::new(client.clone()));");
        let recorded = at("tasks.spawn(follow(client.clone(), serving.current.clone(), members));");
        assert!(source < recorded);
        let follow = item(&code, "\nasync fn follow(");
        assert!(follow.contains("torngat_members::leader::follow_leader(current, every)"));
        assert!(follow.contains("torngat_members::leader::FOLLOW_EVERY"));
        // Nowhere else: one recorder for each program's `Current`.
        assert_eq!(code.matches("follow_leader(").count(), 1);
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // The customers' program's (#571), for its API's.
        let tenant = std::fs::read_to_string(src.join("tenant.rs")).unwrap();
        let services = item(code_of(&tenant), "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        let source = at("current.read_from(Arc::new(client.clone()));");
        let shown = at("current: current.clone(),");
        let recorded = at("tasks.spawn(follow(client, current.clone()));");
        assert!(source < shown && shown < recorded);
        // The operators' program's, for its API's: the one both modes have.
        let platform = std::fs::read_to_string(src.join("platform.rs")).unwrap();
        let platform = code_of(&platform);
        let common = item(platform, "\nimpl Common {");
        let at = |s: &str| common.find(s).expect(s);
        let source = at("current.read_from(Arc::new(client.clone()));");
        assert!(source < at("current: self.current.clone(),"));
        for (mode, source, recorded) in [
            (
                "\nasync fn services(",
                "let api = Common::new(a, &client)?;",
                "tasks.spawn(follow(client.clone(), current.clone()));",
            ),
            (
                "\nfn without_services(",
                "let api = Common::new(a, &client)?;",
                "follow_leader(current, FOLLOW_EVERY).await;",
            ),
        ] {
            let of = item(platform, mode);
            assert!(of.find(source).expect(source) < of.find(recorded).expect(recorded));
        }
        assert_eq!(platform.matches("follow_leader(").count(), 1);
        // Both halves of a controller's: neither program has a node index to record the leader's
        // (`the_customers_program_of_a_cut_off_leader_loses_the_lead`).
        let text = std::fs::read_to_string(src.join("api_program.rs")).unwrap();
        let follow = item(code_of(&text), "\npub(crate) async fn follow(");
        assert!(follow.contains("follow_leader(current.clone(), FOLLOW_EVERY)"));
        assert!(follow.contains("confirm_lead(current, CONFIRM_EVERY, confirm)"));
        for f in ["main.rs", "member.rs", "standby_api.rs", "tenant.rs"] {
            let text = std::fs::read_to_string(src.join(f)).unwrap();
            assert_eq!(code_of(&text).matches("follow_leader(").count(), 0, "{f}");
        }
    }

    /// #157 PR B2 (owner's decision Q359 a): the hold after a new lead is off in `Sched::new` and
    /// set here, on the scheduling code's context whose loops run: since #144 S2-8c the scheduling
    /// program's, once, in `schedule.rs`; and the controller program runs its own loop alone. The
    /// state the API shows (`status.scheduler`) is, since #571 AS-3, what the scheduling program says
    /// to the controller program: one value per binding of its sockets, given to the scheduling
    /// socket, which takes it, and to the operators' program's, which reads it and serves the API that
    /// shows it. A scan of the source, so a signal: the hold itself is tested in the controller, the
    /// state through the three programs in `tests/split.rs`
    /// (`a_leader_without_its_scheduling_program_says_so_and_keeps_the_lead`).
    #[test]
    fn start_services_sets_the_hold_and_hands_the_scheduler_state_to_the_api() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = std::fs::read_to_string(src.join("schedule.rs")).unwrap();
        let schedule = code_of(&text);
        let runs = item(schedule, "\npub(crate) async fn run(");
        let at = |s: &str| runs.find(s).expect(s);
        let made = at("Sched::streamed(Seam::connected(client.clone()), stream);");
        let hold = at("sched.with_placement_hold(torngat_controller::PLACEMENT_HOLD);");
        let run = at("sched.run(ROUND)");
        assert!(made < hold && hold < run);
        // The leader's passes read the stream, which is served after the control endpoint, so that
        // no node is found silent that could not be heard.
        let code = serve_code();
        let services = item(&code, "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        let listens = at("torngat_controller::tls::listen(a.control,");
        let serves = at("control endpoint stopped");
        let streams = at("stream.serve(heard_socket,");
        assert!(listens < serves && serves < streams);
        // Once: one context, one hold, one pair of loops.
        assert_eq!(schedule.matches("with_placement_hold(").count(), 1);
        assert_eq!(schedule.matches("Sched::streamed(").count(), 1);
        assert_eq!(schedule.matches("sched.run(").count(), 1);
        // The state: said by the scheduling program, held by the controller program.
        let at_in = |code: &str, s: &str| code.find(s).expect(s);
        let said = at_in(runs, "says(client.clone(), sched.status());");
        assert!(at_in(runs, "sched.with_placement_hold(") < said);
        assert_eq!(schedule.matches("report_scheduler(").count(), 1);
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let main = code_of(&text);
        let seam = item(main, "\nimpl KeysSide {");
        let one = at_in(seam, "let says = torngat_seam::SchedulerSays::default();");
        let read = at_in(seam, "h.platform.clone().with_scheduler_says(says.clone())");
        let taken = at_in(seam, "h.scheduling.clone().with_scheduler_says(says)");
        assert!(one < read && read < taken);
        assert_eq!(main.matches("SchedulerSays::default()").count(), 1);
        assert_eq!(main.matches("with_scheduler_says(").count(), 2);
        // The controller program: its own loop, no scheduling loop.
        assert!(item(main, "\nimpl KeysSide {").contains("ctl.clone().run_own_loop("));
        for no in ["run_scheduler(", "with_placement_hold(", "sched()"] {
            assert_eq!(main.matches(no).count(), 0, "{no}");
        }
    }

    /// #144 S2-8c (S8-N1, S6-N1; fails first: `serve.rs` made the scheduling client, the context and
    /// its loops): the serving program names no scheduling client, no scheduling context and
    /// neither of its loops; the scheduling program's file is the one that does. A scan of the
    /// source, so a signal: the calls its socket refuses it are the boundary
    /// (`the_controller_program_admits_the_scheduling_user_on_its_scheduling_socket`).
    #[test]
    fn the_serving_program_runs_no_scheduling_loop() {
        let code = serve_code();
        for no in [
            "Caller::Scheduling",
            "SCHEDULE,",
            "Sched::",
            "Sched,",
            "run_scheduler(",
            "with_placement_hold(",
            "Seam::scheduling(",
        ] {
            assert_eq!(code.matches(no).count(), 0, "{no}");
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let schedule = std::fs::read_to_string(src.join("schedule.rs")).unwrap();
        for yes in [
            "Caller::Scheduling",
            "SCHEDULE,",
            "Sched::",
            "with_placement_hold(",
        ] {
            assert!(code_of(&schedule).contains(yes), "{yes}");
        }
    }

    /// #144 S2-8b (S8-N2): the liveness stream's socket is bound once the control endpoint
    /// listens, in mode services only, and its server is given the table alone. The scheduler's
    /// state is not on it since #571 AS-3: this program holds none, the API asks the controller
    /// program for it. A scan of the source, so a signal.
    #[test]
    fn the_liveness_stream_shows_its_state_apart_from_the_api_s() {
        let code = serve_code();
        let services = item(&code, "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        let listens = at("torngat_controller::tls::listen(a.control,");
        let bound = at("bind_heard(a.seam_dir.as_deref())?;");
        let made = at("heard::Server::new(Arc::new(table))");
        assert!(listens < bound && bound < made);
        // Among the listeners: the program ends once it is not served.
        at("listeners.spawn(async move { format!(\"liveness stream stopped:");
        for no in ["SchedulerStatus", "SchedulerSays", "scheduler_state"] {
            assert_eq!(code.matches(no).count(), 0, "{no}");
        }
        assert_eq!(code.matches("bind_heard(").count(), 1);
        assert_eq!(code.matches("heard::Server::new(").count(), 1);
    }

    /// #144 S2-3a-2: the join endpoint asks the join's operations on the controller's own handle
    /// (which `with_ca` gave them), so that one table of open TPM challenges serves the
    /// controller. Since #144 S2-6e the serving program builds the one join service on its
    /// client's handle, which reaches the handle the controller program serves (`ctl.seam`), and
    /// names no `Signing`. A scan of the source, so a signal (the table itself:
    /// `a_challenge_outlives_the_join_service_that_began_it`).
    #[test]
    fn start_services_builds_the_join_service_on_the_controller_s_handle() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let code = code_of(&text);
        let keys = item(code, "\nasync fn start_keys_side(");
        let at = |s: &str| keys.find(s).expect(s);
        assert!(at(".with_ca(ca.clone())") < at("serving: ctl.seam.clone()"));
        assert!(!keys.contains("Signing") && !code.contains("JoinService::new("));
        let serve = serve_code();
        let serving = item(&serve, "\nasync fn services(");
        let at = |s: &str| serving.find(s).expect(s);
        let handle = at("let seam = Seam::connected(client.clone());");
        let joins = at("let joins = torngat_controller::JoinService::new(seam);");
        let served = at("torngat_controller::serve_join(joins,");
        // The passes to the leader leave from this member's address as it is known at each one.
        assert!(serving.contains(".from(move || ours.own_address(&asked)"));
        assert!(handle < joins && joins < served);
        assert_eq!(serve.matches("JoinService::new(").count(), 1);
        assert!(
            !serve.contains("Signing"),
            "the serving program makes a Signing"
        );
    }

    /// #144 Q364 c, #571: a controller asks its three server certificates through
    /// `Server.Certificate` on the controller's own handle (`ctl.seam`, which `with_ca` gave the
    /// operations), at load and at the hourly check, and gives neither load the CA. Since #144
    /// S2-6e the serving program does, on its client's handle, with the CA's certificate `Describe`
    /// gave; since #571 the operators' and the customers' program do so for their side of the API's,
    /// before anything of their own listens, and the serving program for the controller's alone. A scan
    /// of the source, so a signal (the certificates themselves: `certs.rs`'s tests).
    #[test]
    fn start_services_asks_its_server_certificates_on_the_controller_s_handle() {
        let load = |role| {
            format!(
                "certs::ServerCert::load_or_issue(&tls, ServerRole::{role}, &asker, now).await?"
            )
        };
        let asks = "let asker = certs::Asker::on_handle(seam.clone(), ca_der.clone());";
        let code = serve_code();
        let services = item(&code, "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        assert!(services.contains("client.ca_certificate_pem()"));
        let asker = at(asks);
        let loaded = at(&load("Controller"));
        assert!(asker < loaded);
        assert_eq!(services.matches("load_or_issue(").count(), 1);
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/platform.rs"))
                .unwrap();
        let platform = code_of(&text);
        let operators = item(platform, "\nasync fn services(");
        let its = |s: &str| operators.find(s).expect(s);
        assert!(item(platform, "\nimpl Common {").contains("client.ca_certificate_pem()"));
        let asks_it = "certs::Asker::on_handle(api.seam.clone(), api.ca_der.clone());";
        let its_load =
            "certs::ServerCert::load_or_issue(&api.tls, ServerRole::Platform, &asker, now)";
        assert!(its(asks_it) < its(its_load));
        assert_eq!(platform.matches("load_or_issue(").count(), 1);
        assert_eq!(platform.matches("Asker::").count(), 1);
        for opened in ["bind_uploads(", "standby_api::serve("] {
            assert!(its(its_load) < its(opened), "{opened}");
        }
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tenant.rs"))
                .unwrap();
        let customers = item(code_of(&text), "\nasync fn services(");
        let its = |s: &str| customers.find(s).expect(s);
        assert!(customers.contains("client.ca_certificate_pem()"));
        assert!(its(asks) < its(&load("Api")));
        assert_eq!(customers.matches("load_or_issue(").count(), 1);
        assert_eq!(customers.matches("Asker::").count(), 1);
        for opened in ["bind_uploads(", "network_listener(a.api_tls,"] {
            assert!(its(&load("Api")) < its(opened), "{opened}");
        }
        // S6-N3: it says that it serves only with its pair loaded and its listeners open.
        let says = at("client.report_serving(");
        for opened in [
            at("torngat_controller::tls::listen(a.control,"),
            at("torngat_controller::tls::listen(a.join,"),
        ] {
            assert!(loaded < opened && opened < says);
        }
        assert_eq!(code.matches("report_serving(").count(), 1);
        assert!(services.contains("asker,"), "the renewer asks the same way");
        assert_eq!(services.matches("Asker::").count(), 1);
        // The controller program asks none but the pointing endpoint's (`run_void`).
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        assert_eq!(code_of(&text).matches("load_or_issue(").count(), 1);
    }

    /// #144 Q364 c: a controller that stood down (`run_void`) has no store and so no handle: it
    /// asks its control endpoint's certificate of `Server.Certificate`'s function directly, with
    /// the CA it loads, for the controller role only (it serves no API). A scan of the source, so
    /// a signal (the function itself: `crates/controller/tests/operations.rs`).
    #[test]
    fn run_void_asks_the_operation_s_function_for_the_controller_role_only() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let run = item(code_of(&text), "\nasync fn run_void(");
        let at = |s: &str| run.find(s).expect(s);
        let asker = at("certs::Asker::new(");
        let call = at("torngat_controller::signing::server_certificate(&ca, role, &csr, at)");
        let load =
            at("certs::ServerCert::load_or_issue(&pki, ServerRole::Controller, &asker, now)");
        assert!(asker < call && call < load);
        assert_eq!(run.matches("load_or_issue(").count(), 1);
        assert_eq!(run.matches("server_certificate(").count(), 1);
        assert!(!run.contains("ServerRole::Api"), "run_void serves no API");
        assert!(!run.contains("on_handle("), "run_void has no handle");
    }

    /// #443 (S1, owner's decisions Q375 a, Q378 a): a controller removes the uploads' temporary
    /// files before the API's listeners are made, and runs the clean-up of its uploads once its
    /// `Current` has a source, at the period stated to operators, as a task whose end ends the
    /// services. Since #571 the operators' program does all of it for the platform's images and the
    /// customers' program for projects'. A scan of the source, so a signal: the clean-up itself is
    /// tested in the controller.
    #[test]
    fn start_services_cleans_up_the_uploads() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = std::fs::read_to_string(src.join("api_program.rs")).unwrap();
        let code = code_of(&text);
        let made = item(code, "\npub(crate) async fn uploads(");
        let at = |s: &str| made.find(s).expect(s);
        assert!(at("torngat_uploads::Uploads::new(dir);") < at("uploads.remove_temporary().await"));
        // Both programs' uploads leave the store room (#571).
        at("Ok(uploads.keeping_free())");
        let text = std::fs::read_to_string(src.join("platform.rs")).unwrap();
        let platform = code_of(&text);
        let services = item(platform, "\nasync fn services(");
        let at = |s: &str| services.find(s).expect(s);
        let temporary = at("let uploads = uploads(&a.data).await?;");
        // What gives its `Current` a source (`every_member_that_does_not_lead_records_…`).
        let source = at("Common::new(a, &client)?;");
        let listeners = at("standby_api::serve(");
        let runs = at("run(seam, current, uploads, UPLOADS_EVERY).await;");
        assert!(temporary < listeners && source < runs && listeners < runs);
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tenant.rs"))
                .unwrap();
        let customers = item(code_of(&text), "\nasync fn services(");
        let its = |s: &str| customers.find(s).expect(s);
        let temporary = its("let uploads = uploads(&a.data).await?;");
        let (source, listeners) = (its("current.read_from("), its("network_listener("));
        let runs = its("run_for_projects(seam, current, uploads, UPLOADS_EVERY).await;");
        assert!(temporary < listeners && source < runs && listeners < runs);
        its("\"upload clean-up stopped\"");
        assert!(
            services.contains("\"upload clean-up stopped\""),
            "a task of its own"
        );
        assert!(platform.contains("use torngat_controller::uploads::{UPLOADS_EVERY, run};"));
        assert_eq!(platform.matches("run(seam, current, uploads,").count(), 1);
        // The serving program keeps none (#571): it removes what it had.
        let serve = serve_code();
        assert!(!serve.contains("uploads::run") && !serve.contains("torngat_uploads"));
        assert!(!serve.contains(" Uploads::new("));
    }

    /// #144 S2-6a: the controller program re-signs its node's certificate at start and hourly,
    /// apart from the server certificates' renewer: it makes one `OwnNode` (the CA and the store,
    /// the agent's node certificates), re-signs once before its sockets are bound (so before the
    /// serving program's endpoints listen), then spawns its loop, every `certs::CHECK_EVERY` (one
    /// hour), as a task whose end ends the services; the renewer, the serving program's since
    /// #144 S2-6e, holds no `OwnNode`. A scan of the source, so a signal: the re-signing itself
    /// is tested in `certs.rs` (`each_check_renews_all_and_retries_a_failed_node_re_sign`).
    #[test]
    fn start_services_re_signs_its_node_s_certificate_at_start_and_hourly() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = std::fs::read_to_string(dir.join("main.rs")).unwrap();
        let code = code_of(&text);
        let keys = item(code, "\nasync fn start_keys_side(");
        let at = |s: &str| keys.find(s).expect(s);
        let made = at("let own_node = own_certs::OwnNode {");
        let at_start = at("if let Err(e) = own_node.node(time::OffsetDateTime::now_utc()).await {");
        assert!(made < at_start);
        let start = item(code, "\nasync fn start_services(");
        let at = |s: &str| start.find(s).expect(s);
        let (binds, runs) = (at("keys.seam(seam_at, program)?"), at("keys.run(serves,"));
        assert!(at("start_keys_side(") < binds && binds < runs);
        let run = item(code, "\nimpl KeysSide {");
        assert!(run.contains("own_node: tokio::spawn(own_node.run()),"));
        assert_eq!(code.matches("OwnNode {").count(), 1);
        assert_eq!(code.matches("own_node.run()").count(), 1);
        assert!(
            !serve_code().contains("OwnNode"),
            "the renewer's program holds one"
        );
        let serve = item(
            code,
            "\n    async fn serve(&mut self, ending: &mut Ending<'_>)",
        );
        assert!(serve.contains("r = &mut self.own_node =>"));
        // The loop: a check every `CHECK_EVERY`, one hour.
        let own = std::fs::read_to_string(dir.join("own_certs.rs")).unwrap();
        let run = item(code_of(&own), "\n    pub async fn run(self) {");
        assert!(run.contains("tokio::time::sleep(crate::certs::CHECK_EVERY).await;"));
        assert!(run.contains("self.check(OffsetDateTime::now_utc()).await;"));
        assert_eq!(certs::CHECK_EVERY, Duration::from_secs(3600));
    }

    /// #144 S2-6c, S2-6e: the serving code takes a handle and no store: `serve.rs` names no peer
    /// transport (`wired`, which holds the store), no store, CA, platform key, controller
    /// (`ctl`, `torngat_controller::Controller`), re-signing of a node or keys' directory; its
    /// handle is its client's. The scan finds the same names in the keys' side of the controller
    /// program. A scan of the source, so a signal (the serving value itself:
    /// `the_control_service_holds_no_store_and_no_key`; the files and keys it names:
    /// `the_serving_program_names_no_key_and_no_store_file`).
    #[test]
    fn the_serving_half_takes_a_handle_and_no_store() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let code = code_of(&text);
        // The names of the keys' side, as words of the code (comments left out).
        let named = |item: &str| -> std::collections::BTreeSet<String> {
            const NAMES: &[&str] = &[
                "wired",
                "Wired",
                "store",
                "Store",
                "Ca",
                "ca",
                "PlatformKey",
                "platform_key",
                "platform_key_path",
                "Opened",
                "ctl",
                "OwnNode",
                "Signing",
            ];
            let code: Vec<&str> = item
                .lines()
                .map(|l| l.split("//").next().unwrap_or(""))
                .collect();
            let mut names: std::collections::BTreeSet<String> = code
                .iter()
                .flat_map(|l| l.split(|c: char| !(c.is_alphanumeric() || c == '_')))
                .filter(|w| NAMES.contains(w))
                .map(str::to_string)
                .collect();
            let code = code.join("\n");
            // `Controller` alone is also a server certificate's role (`ServerRole::Controller`).
            let paths = [
                "wired.store",
                "data.join(\"keys\")",
                "torngat_controller::Controller",
            ];
            for path in paths {
                if code.contains(path) {
                    names.insert(path.to_string());
                }
            }
            names
        };
        let serve = serve_code();
        assert_eq!(
            named(&serve),
            Default::default(),
            "serve.rs names the keys' side"
        );
        let services = item(&serve, "\nasync fn services(");
        assert!(services.contains("let seam = Seam::connected(client.clone());"));
        assert!(services.contains("Serving::new(seam.clone())"));
        // The scan sees them where they are: in the keys' side.
        let keys = named(item(code, "\nasync fn start_keys_side("));
        for name in [
            "wired.store",
            "data.join(\"keys\")",
            "ca",
            "store",
            "ctl",
            "torngat_controller::Controller",
            "Opened",
            "platform_key_path",
        ] {
            assert!(
                keys.contains(name),
                "{name} not found in the keys' side: {keys:?}"
            );
        }
    }

    /// #144 S2-6d (spec-144-s2-6 3.6): the controller program stops its seam's servers before
    /// its peer listener and its store (the store must
    /// outlive the servers, which let the writes in progress end), and a server that ends on its
    /// own ends the services as any other does. A scan of the source, so a signal: the servers'
    /// own stop is tested in `crates/seam`
    /// (`a_server_that_stops_waits_for_its_running_calls_within_its_grace`,
    /// `a_server_that_stops_cuts_what_its_grace_did_not_end`).
    #[test]
    fn the_seam_stops_before_the_peer_listener_and_the_store() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = std::fs::read_to_string(src.join("main.rs")).unwrap();
        let code = code_of(&text);
        let stop = item(code, "\n    async fn stop(self) {");
        let at = |s: &str| stop.find(s).expect(s);
        let desk = at("self.follower.abort();");
        let seam = at("self.seam.stop().await;");
        assert!(desk < seam, "the desk of the keys first");
        assert_eq!(code.matches(".seam.stop()").count(), 1);
        let run = item(code, "\nasync fn run_controller(");
        let at = |s: &str| run.find(s).expect(s);
        let services = at("services.stop().await;");
        let peer = at("let _ = stop_peer.send(true);");
        let listener = at("let _ = peer.await;");
        let store = at("store.shutdown().await");
        assert!(services < peer && peer < listener && listener < store);
        let serve = item(
            code,
            "\n    async fn serve(&mut self, ending: &mut Ending<'_>)",
        );
        assert!(serve.contains("r = &mut self.seam.serving =>"));
        assert!(serve.contains("r = &mut self.seam.scheduling =>"));
        assert!(serve.contains("r = &mut self.seam.platform =>"));
        assert!(serve.contains("r = ended(&mut self.seam.tenant) =>"));
        // The seam's stop sends it to every server and waits for each.
        let text = std::fs::read_to_string(src.join("seam_sockets.rs")).unwrap();
        let tasks = item(code_of(&text), "\nimpl SeamTasks {");
        let at = |s: &str| tasks.find(s).expect(s);
        assert!(at("let _ = self.stop.send(true);") < at("let _ = server.await;"));
        assert!(tasks.contains("let servers = [self.serving, self.scheduling, self.platform];"));
        assert!(tasks.contains("for server in servers.into_iter().chain(self.tenant) {"));
    }

    /// #144 S2-6e: `init` and a `restore` make no server key and no server certificate: both write
    /// the controller's files with `set_up_controller`, which writes the CA's two into `pki/` and
    /// nothing else, and name no other maker (as processes: `backup_and_restore`,
    /// `a_controller_without_an_api_certificate_gets_one_and_serves_it`).
    #[test]
    fn init_and_restore_make_no_server_pair() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let made = offline::wire::KeyMade {
            csr: torngat_pki::ca::node_csr(&key).unwrap(),
            storage: torngat_pki::KeyStorage::File,
            ek_sha256: None,
        };
        let who = (&Name::new("n1").unwrap(), uuid::Uuid::from_u128(7));
        set_up_controller(dir.path(), &ca, who, &made, None).unwrap();
        let files = |d: &Path| -> std::collections::BTreeSet<String> {
            let entries = std::fs::read_dir(d).unwrap();
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        assert_eq!(files(dir.path()), ["pki".to_owned()].into());
        let pki = files(&dir.path().join("pki"));
        assert_eq!(pki, ["ca.key".to_owned(), "ca.pem".to_owned()].into());
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for f in ["backup.rs", "offline/controller_half.rs"] {
            let text = std::fs::read_to_string(src.join(f)).unwrap();
            let code = code_of(&text);
            assert!(code.contains("set_up_controller("), "{f}");
            for maker in ["ServerRole", "issue_server", "ServerCert", "load_or_issue"] {
                assert!(!code.contains(maker), "{f}: {maker}");
            }
        }
    }

    /// Q521 a, #144 S2-6e (fails first: the desk opened and the report was made at the start of the
    /// services, whatever the serving program did): the desk of the keys a leader needs is open,
    /// and the node's report says that it runs the controller's services, only while the serving
    /// program says that it serves; both end when it says no more or is gone, and come back. The
    /// first time it says so, the certificates a leader issued this node go, not before.
    #[tokio::test]
    async fn the_desk_and_the_report_follow_the_serving_program() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("controller");
        std::fs::create_dir_all(d.join("member")).unwrap();
        let issued = d.join("member/controller.pem");
        std::fs::write(&issued, "leader-issued").unwrap();
        let store = torngat_store::Store::open(
            &dir.path().join("store"),
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        let ctl = torngat_controller::Controller::new(store.clone(), key);
        let desk = torngat_controller::controller_keys::Desk::default();
        let reports = program::Reports::default();
        let (says, serves) = tokio::sync::watch::channel(false);
        let follower = tokio::spawn(follow_serving(
            serves,
            desk.clone(),
            ctl,
            reports.clone(),
            d.clone(),
        ));
        // The desk's answer to a member: closed, it says so (open, this controller has no CA to
        // give).
        let giver = desk.giver();
        let open = async || {
            let caller = torngat_peer::auth::Caller {
                id: 2,
                spki_sha256: "ab".repeat(32),
            };
            let refused = giver(caller).await.unwrap_err();
            !refused.message().contains("services are not running")
        };
        let becomes = async |on: bool| {
            let until = tokio::time::Instant::now() + Duration::from_secs(10);
            while (open().await, reports.now().services == Some(true)) != (on, on) {
                assert!(tokio::time::Instant::now() < until, "not {on}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        becomes(false).await;
        assert!(issued.exists(), "removed before the serving program serves");
        for _ in 0..2 {
            says.send_replace(true);
            becomes(true).await;
            assert!(
                !issued.exists(),
                "the leader-issued certificate is still there"
            );
            says.send_replace(false);
            becomes(false).await;
        }
        says.send_replace(true);
        becomes(true).await;
        // Its server gone.
        drop(says);
        becomes(false).await;
        follower.abort();
        store.shutdown().await.unwrap();
    }

    /// A controller's peer listener gives the keys a leader needs (`with_keys`) with the desk
    /// opened only while its serving program says that it serves (`follow_serving`, #144 S2-6e:
    /// `the_desk_and_the_report_follow_the_serving_program`), and no other listener or desk does: a
    /// scan of the source, not a proof (the giving itself: `controller_keys`' tests).
    #[test]
    fn a_controller_s_peer_listener_gives_the_keys_while_its_services_run() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let code = code_of(&text);
        let run = item(code, "\nasync fn run_controller(");
        let at = |s: &str| run.find(s).expect(s);
        let desk = at("let desk = torngat_controller::controller_keys::Desk::default();");
        let giver = at("let giver = desk.giver();");
        let listener = at(".with_keys(giver.clone())");
        let start = at("start_services(&data, &node, (&agent, &reports), &opened, &desk, seam)");
        assert!(desk < giver && giver < listener && listener < start);
        let follow = item(code, "\nasync fn follow_serving(");
        let at = |s: &str| follow.find(s).expect(s);
        let opens = at("open.get_or_insert_with(|| desk.open(ctl.clone()));");
        assert!(at("if on {") < opens && opens < at("} else {"));
        assert!(at("} else {") < at("open.take()"));
        assert_eq!(code.matches(".with_keys(").count(), 1);
        assert_eq!(code.matches("desk.open(").count(), 1);
    }

    /// #141 (Q260 a): only a controller's listener answers which leader it follows. The answer is
    /// made once (`meeting::naming`), in `run_controller`, and given to its listener; the listener
    /// of a member that does not vote has none and refuses the call as unknown. A scan of the
    /// source, not a proof (the answer itself: `torngat_peer`'s tests).
    #[test]
    fn only_the_controller_s_run_answers_the_leader_call() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut calls = Vec::new();
        let mut dirs = vec![src.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.extend([p]);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let n = code_of(&text).matches("meeting::naming(").count();
                    calls.extend(std::iter::repeat_n(p.clone(), n));
                }
            }
        }
        assert_eq!(calls, [src.join("main.rs")], "one call, in main.rs");
        let text = std::fs::read_to_string(src.join("main.rs")).unwrap();
        let run = item(code_of(&text), "\nasync fn run_controller(");
        assert_eq!(run.matches("meeting::naming(").count(), 1);
        assert_eq!(run.matches(".with_leader(naming").count(), 1);
    }

    /// Q10-2 a′: only a voter's peer listener takes a former member's address. `run_controller`
    /// (the run of a controller that votes) makes its listener with `controller_listener`, the one
    /// call of it in this program; the listener of a member that does not vote (`member::run`)
    /// stays a member's (`listener`). A scan of the source, not a proof (the admission itself:
    /// `torngat_peer`'s tests).
    #[test]
    fn only_the_controller_s_run_takes_former_addresses() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut calls = Vec::new();
        let mut dirs = vec![src.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.extend([p]);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let n = code_of(&text).matches("controller_listener(").count();
                    calls.extend(std::iter::repeat_n(p.clone(), n));
                }
            }
        }
        assert_eq!(calls, [src.join("main.rs")], "one call, in main.rs");
        let text = std::fs::read_to_string(src.join("main.rs")).unwrap();
        let run = item(code_of(&text), "\nasync fn run_controller(");
        assert_eq!(run.matches("controller_listener(").count(), 1);
        assert_eq!(run.matches(".listener(").count(), 0);
        let text = std::fs::read_to_string(src.join("member.rs")).unwrap();
        assert!(code_of(&text).contains("move || w.listener(bootstrap.clone()),"));
    }

    /// A key file given where a fingerprint goes (a mistake) is refused without being echoed:
    /// clap takes it as the value, and the fingerprint check names no part of it. For `init`,
    /// `restore`, `set-admin-key` and `recover-store`.
    #[test]
    fn a_key_given_as_a_fingerprint_is_never_echoed() {
        use clap::Parser;
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        for text in [file.as_str(), "-----BEGIN PRIVATE KEY-----"] {
            for argv in [
                vec![
                    "torngatd",
                    "init",
                    "--name",
                    "n1",
                    "--peer-address",
                    "192.0.2.10",
                    "--admin-key",
                    text,
                ],
                vec!["torngatd", "restore", "--backup", "b", "--admin-key", text],
                vec!["torngatd", "set-admin-key", text],
                vec![
                    "torngatd",
                    "recover-store",
                    "--without",
                    "k2",
                    "--admin-key",
                    text,
                ],
            ] {
                let said = match Cli::try_parse_from(&argv) {
                    Err(e) => e.to_string(),
                    Ok(cli) => match cli.cmd {
                        Cmd::Init { admin_key, .. } | Cmd::Restore { admin_key, .. } => {
                            admin_keys_from(&admin_key, ADMIN_KEY_NAME)
                                .unwrap_err()
                                .to_string()
                        }
                        Cmd::SetAdminKey { fingerprint, .. }
                        | Cmd::RecoverStore {
                            admin_key: Some(fingerprint),
                            ..
                        } => admin_keys_from(&fingerprint, ADMIN_KEY_NAME)
                            .unwrap_err()
                            .to_string(),
                        _ => unreachable!(),
                    },
                };
                assert!(
                    !said.contains("PRIVATE") && !said.contains("BEGIN"),
                    "{:?}: {said}",
                    argv[1]
                );
            }
        }
    }

    /// A fingerprint for the tests.
    const FP: &str =
        "torngatk1-sha256:abababababababababababababababababababababababababababababababab";

    /// The administrator keys `data`'s store holds, read with the store opened and stopped.
    async fn keys_of(data: &Path) -> Option<torngat_apiserver::admin_keys::AdminKeys> {
        let s = open_store(data, Cluster::Existing, 1).await.unwrap();
        let v = s
            .get(&torngat_apiserver::admin_keys::admin_keys_key().unwrap())
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        v.and_then(|v| torngat_apiserver::admin_keys::AdminKeys::decode(&v.value))
    }

    /// Whether `data`'s store holds the admin token's digest of a version before administrator
    /// keys, read with the store opened and stopped.
    async fn holds_former_token(data: &Path) -> bool {
        let s = open_store(data, Cluster::Existing, 1).await.unwrap();
        let key = torngat_apiserver::admin_keys::former_token_key().unwrap();
        let v = s.get(&key).await.unwrap();
        s.shutdown().await.unwrap();
        v.is_some()
    }

    /// `set-admin-key` replaces the keys by one, on a store that holds keys or none (one made
    /// before them, with the admin token's digest, which it deletes: a binary made before
    /// administrator keys then refuses the store), and refuses, writing nothing: a malformed
    /// fingerprint or name, a store with more than one voter or whose one voter is another member
    /// (an offline write there is not the cluster's), and a node that is not a controller.
    #[tokio::test]
    async fn set_admin_key_replaces_the_keys_only_on_the_only_voter() {
        let data = split();
        controller_data_split(&data, 1, &[1]).await;
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        s.put(
            torngat_apiserver::admin_keys::former_token_key().unwrap(),
            format!(r#"{{"version":1,"sha256":"{}"}}"#, "ab".repeat(32)).into_bytes(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        for (fp, name) in [(&FP[1..], "admin"), (FP, "Admin"), ("", "admin")] {
            assert!(
                set_admin_key_cmd(data.path().into(), fp, name)
                    .await
                    .is_err()
            );
        }
        assert_eq!(keys_of(data.controller()).await, None, "nothing written");
        assert!(
            holds_former_token(data.controller()).await,
            "nothing deleted"
        );
        set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap();
        assert_eq!(
            keys_of(data.controller()).await,
            Some(admin_keys_from(FP, "admin").unwrap())
        );
        assert!(
            !holds_former_token(data.controller()).await,
            "the digest is gone"
        );
        // Again, over a list of two: the whole list is replaced.
        let two = admin_keys_from(FP, "admin")
            .unwrap()
            .with(torngat_apiserver::admin_keys::AdminKey {
                name: Name::new("spare").unwrap(),
                fingerprint: torngat_pki::admin::AdminFingerprint([1; 32]),
            })
            .unwrap();
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        s.put(
            torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
            two.encode().unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        let other = format!("torngatk1-sha256:{}", "cd".repeat(32));
        set_admin_key_cmd(data.path().into(), &other, "new")
            .await
            .unwrap();
        assert_eq!(
            keys_of(data.controller()).await,
            Some(admin_keys_from(&other, "new").unwrap())
        );

        let data = split();
        controller_data_split(&data, 1, &[1, 2]).await;
        let e = set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("the store has 2 voters"), "{e}");

        // Member 1 opens a store whose one voter is member 2.
        let data = split();
        controller_data_split(&data, 2, &[2]).await;
        let e = set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("this controller is not a voter of its store"),
            "{e}"
        );

        let data = tempfile::tempdir().unwrap();
        std::fs::write(
            data.path().join("node.json"),
            br#"{"role":"agent","name":"n2","controller":"192.0.2.1:7443"}"#,
        )
        .unwrap();
        let e = set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, "this node is not a controller");
    }

    /// `set-admin-key` deletes the admin token's digest before it writes the keys, so a run cut
    /// between the two leaves no digest beside the new keys (a binary made before administrator
    /// keys refuses that store); a store left as such a cut leaves it (no digest, the old keys)
    /// is set by a run again.
    #[tokio::test]
    async fn set_admin_key_deletes_the_old_digest_first() {
        use torngat_apiserver::admin_keys::{admin_keys_key, former_token_key};
        use torngat_store::{Precondition, Prefix};
        let data = split();
        controller_data_split(&data, 1, &[1]).await;
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        let digest = format!(r#"{{"version":1,"sha256":"{}"}}"#, "ab".repeat(32)).into_bytes();
        s.put(former_token_key().unwrap(), digest, Precondition::Absent)
            .await
            .unwrap();
        let mut watch = s.watch(Prefix::new("platform", ["settings"]).unwrap());
        replace_admin_keys(&s, &admin_keys_from(FP, "admin").unwrap())
            .await
            .unwrap();
        let first = watch.next().await.unwrap();
        let second = watch.next().await.unwrap();
        assert_eq!(
            (first.key, first.value.is_none()),
            (former_token_key().unwrap(), true),
            "the digest is deleted first"
        );
        assert_eq!(second.key, admin_keys_key().unwrap());
        assert!(first.revision < second.revision);
        // The state a cut after the delete leaves: no digest, the keys of before.
        let before =
            admin_keys_from(&format!("torngatk1-sha256:{}", "cd".repeat(32)), "old").unwrap();
        s.put(
            admin_keys_key().unwrap(),
            before.encode().unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        assert!(
            !holds_former_token(data.controller()).await,
            "no digest left"
        );
        set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap();
        assert_eq!(
            keys_of(data.controller()).await,
            Some(admin_keys_from(FP, "admin").unwrap())
        );
        assert!(!holds_former_token(data.controller()).await);
    }

    /// `new-recovery-code` opens its store as `set-admin-key` does: refused on a store with two
    /// voters, and on one whose one voter is another member, with no backup code made.
    #[tokio::test]
    async fn a_new_recovery_code_is_refused_unless_this_controller_is_the_only_voter() {
        let data = split();
        controller_data_split(&data, 1, &[1, 2]).await;
        let e = new_recovery_code(data.path().into())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("the store has 2 voters"), "{e}");
        let data = split();
        controller_data_split(&data, 2, &[2]).await;
        let e = new_recovery_code(data.path().into())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("this controller is not a voter of its store"),
            "{e}"
        );
    }

    /// A refused offline command writes nothing to the store (#235, F-6): on a store with two
    /// voters whose vote is this controller's, committed (it was their leader), `set-admin-key`
    /// and `new-recovery-code` leave its vote and every byte of its log as they were. Opening it
    /// with openraft's leader restore on would have saved a vote of the next term.
    ///
    /// The store is made as a leader leaves it: this controller, its one voter, leads (its vote
    /// for itself is committed), then appends a membership of voters 1 and 2 that cannot commit
    /// without member 2. (A store initialized with both voters is not one: initializing campaigns
    /// at once, and with no network its vote stays uncommitted.)
    #[tokio::test]
    async fn a_refused_offline_command_writes_nothing_to_the_store() {
        // The log's directory holds files only (its lock and its WAL segments).
        fn log_bytes(store: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
            std::fs::read_dir(store.join("log"))
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    let bytes = std::fs::read(&p).unwrap();
                    (p, bytes)
                })
                .collect()
        }
        let data = split();
        controller_data_split(&data, 1, &[1]).await;
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        // A linearizable read waits for the leader's first entry to commit.
        s.get(&torngat_apiserver::admin_keys::admin_keys_key().unwrap())
            .await
            .unwrap();
        s.raft()
            .add_learner(2, torngat_store::Node::default(), false)
            .await
            .unwrap();
        // Appended at once; its commit never comes.
        let never = std::time::Duration::from_millis(500);
        tokio::time::timeout(never, s.raft().change_membership([1u64, 2], false))
            .await
            .unwrap_err();
        s.shutdown().await.unwrap();
        let store = member::store_dir(data.controller());
        let held = torngat_store::summary(&store).await.unwrap();
        assert_eq!(held.voters(), std::collections::BTreeSet::from([1, 2]));
        let vote = held.vote;
        assert!(
            vote.is_some_and(|v| v.node == 1 && v.committed),
            "the store's vote is this controller's, committed: {vote:?}"
        );
        let log = log_bytes(&store);
        assert!(!log.is_empty());
        let e = set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("the store has 2 voters"), "{e}");
        let e = new_recovery_code(data.path().into())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("the store has 2 voters"), "{e}");
        let after = log_bytes(&store);
        assert_eq!(torngat_store::summary(&store).await.unwrap().vote, vote);
        assert!(after == log, "the log is as it was");
    }

    /// `new-recovery-code` takes the state directory as `run` and `member reset` do: refused,
    /// before it reads or writes anything, while another process (a running daemon) holds it.
    #[tokio::test]
    async fn a_new_recovery_code_is_refused_while_the_state_directory_is_held() {
        let data = tempfile::tempdir().unwrap();
        let running = hold_state(data.path()).unwrap();
        let e = new_recovery_code(data.path().to_path_buf())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("torngatd is running"), "{e}");
        assert_eq!(std::fs::read_dir(data.path()).unwrap().count(), 0);
        drop(running);
    }

    /// `set-admin-key` too, through the same [`open_offline`]: nothing read or written while
    /// the state directory is held.
    #[tokio::test]
    async fn set_admin_key_is_refused_while_the_state_directory_is_held() {
        let data = tempfile::tempdir().unwrap();
        let running = hold_state(data.path()).unwrap();
        let e = set_admin_key_cmd(data.path().to_path_buf(), FP, "admin")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("torngatd is running"), "{e}");
        // It names both units to stop (#144 step 1, S1-6).
        assert!(
            e.contains("systemctl stop torngatd torngat-controller"),
            "{e}"
        );
        assert_eq!(std::fs::read_dir(data.path()).unwrap().count(), 0);
        drop(running);
    }

    /// [`stored_settings`] read straight from `s`, the leader.
    async fn settings_of(s: &torngat_store::Store) -> Res<()> {
        stored_settings(|k| async move { Ok(s.get(&k).await?) }).await
    }

    /// Case 11 of PR A: `run` refuses a store without administrator keys it reads (one made before
    /// them holds only the admin token's digest, which is no longer read), with the message that
    /// names `set-admin-key`; once it has run, the store is taken.
    #[tokio::test]
    async fn a_store_without_administrator_keys_is_refused() {
        use torngat_store::Precondition;
        let data = split();
        controller_data_split(&data, 1, &[1]).await;
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        // As a store made before PR A holds it: the token's digest, the roots, the level.
        s.put(
            torngat_apiserver::admin_keys::former_token_key().unwrap(),
            format!(r#"{{"version":1,"sha256":"{}"}}"#, "ab".repeat(32)).into_bytes(),
            Precondition::Absent,
        )
        .await
        .unwrap();
        torngat_controller::tpm_roots::write(&s, &[]).await.unwrap();
        let own = torngat_controller::level::own().unwrap();
        torngat_members::level::write_first(&s, own).await.unwrap();
        for bad in [None, Some(b"{}".to_vec())] {
            if let Some(v) = bad {
                s.put(
                    torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
                    v,
                    Precondition::None,
                )
                .await
                .unwrap();
            }
            let e = settings_of(&s).await.unwrap_err().to_string();
            assert!(
                e.starts_with("this controller's store holds no administrator keys")
                    && e.contains("torngatd set-admin-key")
                    && e.contains("torngat admin-key new"),
                "{e}"
            );
        }
        s.shutdown().await.unwrap();
        set_admin_key_cmd(data.path().into(), FP, "admin")
            .await
            .unwrap();
        let s = open_store(data.controller(), Cluster::Existing, 1)
            .await
            .unwrap();
        settings_of(&s).await.unwrap();
        s.shutdown().await.unwrap();
    }

    /// `run` refuses a store set up before the TPM vendor roots and the cluster level were kept
    /// there (alpha: no migration), and one that holds them in a form this version does not read,
    /// with what to do; it takes a store that holds them as `init` writes them. (The
    /// administrator keys: `a_store_without_administrator_keys_is_refused`.)
    #[tokio::test]
    async fn a_store_without_the_stored_settings_is_refused() {
        use torngat_store::Precondition;
        let data = tempfile::tempdir().unwrap();
        let s = open_store(data.path(), Cluster::New, 1).await.unwrap();
        s.put(
            torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
            admin_keys_from(FP, "admin").unwrap().encode().unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        let refusal = |e: Box<dyn std::error::Error + Send + Sync>, what: &str| {
            let e = e.to_string();
            assert!(
                e.starts_with(&format!("this controller's store does not hold {what}"))
                    && e.contains("(torngatd init) makes a new cluster")
                    && e.contains("stay on the earlier version"),
                "{e}"
            );
        };
        refusal(settings_of(&s).await.unwrap_err(), "the TPM vendor roots");
        torngat_controller::tpm_roots::write(&s, &[]).await.unwrap();
        refusal(settings_of(&s).await.unwrap_err(), "the cluster level");
        let level_key = torngat_members::level::key().unwrap();
        s.put(level_key, b"{}".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        refusal(settings_of(&s).await.unwrap_err(), "the cluster level");
        let own = torngat_controller::level::own().unwrap();
        s.put(
            torngat_members::level::key().unwrap(),
            torngat_members::level::encode(&torngat_members::level::Stored {
                level: own,
                hold: false,
            })
            .unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        settings_of(&s).await.unwrap();
        s.shutdown().await.unwrap();
    }

    /// A level whose peer number this member does not accept is refused: own 3 against a level
    /// that maps to 1, but not own 2 or own 1.
    #[test]
    fn a_level_whose_peer_number_is_not_accepted_is_refused() {
        let level = torngat_members::level::Level::new(2026, 1).unwrap();
        let e = check_peer_number(3, level).unwrap_err().to_string();
        assert!(
            e.contains("2026.1")
                && e.contains("protocol 1")
                && e.contains("protocol 3")
                && e.contains("one release at a time"),
            "{e}"
        );
        check_peer_number(2, level).unwrap();
        check_peer_number(1, level).unwrap();
    }

    /// A level above this release is refused, naming both, by the check that `run` and `restore`
    /// share; this release's own level and a lower one are taken.
    #[test]
    fn a_level_above_this_release_is_refused() {
        use torngat_members::level::{Level, Stored, encode};
        let roots = torngat_controller::tpm_roots::encode(&[]).unwrap();
        let own = torngat_controller::level::own().unwrap();
        let check = |level: Level| {
            let level = encode(&Stored { level, hold: false }).unwrap();
            check_stored_settings(
                StoredSettings {
                    roots: Some(&roots),
                    level: Some(&level),
                },
                "the backup",
            )
        };
        check(own).unwrap();
        check(Level::new(2000, 1).unwrap()).unwrap();
        let above = Level::new(9999, 999).unwrap();
        let e = check(above).unwrap_err().to_string();
        assert!(
            e.starts_with("the backup holds the cluster level 9999.999, above this release (")
                && e.contains(&own.to_string())
                && e.ends_with("use a release of at least 9999.999"),
            "{e}"
        );
    }

    /// The cluster uid is made once with the cluster and kept; an initialized store without one,
    /// or with a malformed one, does not open.
    #[tokio::test]
    async fn the_store_has_a_cluster_uid_from_its_first_opening() {
        use torngat_store::{ClusterUid, Key, Precondition};
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("store");
        let k = Key::new("compute", ["a"]).unwrap();
        let s = open_store(data.path(), Cluster::New, 1).await.unwrap();
        s.put(k.clone(), b"1".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let uid = ClusterUid::read(&dir).unwrap().unwrap();

        let s = open_store(data.path(), Cluster::Existing, 1).await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(ClusterUid::read(&dir).unwrap(), Some(uid));

        // An initialized store without its file is refused, and nothing makes a new one; put the
        // file back and it opens, data intact.
        std::fs::remove_file(dir.join(torngat_store::cluster::FILE)).unwrap();
        let e = open_store(data.path(), Cluster::Existing, 1)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("initialized but has no cluster uid file"), "{e}");
        assert_eq!(ClusterUid::read(&dir).unwrap(), None);
        uid.create(&dir).unwrap();
        let s = open_store(data.path(), Cluster::Existing, 1).await.unwrap();
        assert_eq!(s.get(&k).await.unwrap().unwrap().value, b"1");
        s.shutdown().await.unwrap();
        assert_eq!(ClusterUid::read(&dir).unwrap(), Some(uid));

        std::fs::write(
            dir.join(torngat_store::cluster::FILE),
            "torngat-cluster 1 x\n",
        )
        .unwrap();
        let e = open_store(data.path(), Cluster::Existing, 1)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("cluster") && e.contains("not a cluster uid file"),
            "{e}"
        );
    }

    /// A uid already written for a store that was never initialized (a crash in between) is kept.
    #[tokio::test]
    async fn a_uid_written_before_initialization_is_kept() {
        use torngat_store::ClusterUid;
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("store");
        private_dir(&dir).unwrap();
        let uid = ClusterUid::from_bytes([9; 16]);
        uid.create(&dir).unwrap();
        let s = open_store(data.path(), Cluster::New, 1).await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(ClusterUid::read(&dir).unwrap(), Some(uid));
    }

    /// Only `init` and `restore` make a cluster: any other opening of a store that is not
    /// initialized is refused, makes no uid and initializes nothing.
    #[tokio::test]
    async fn opening_an_uninitialized_store_makes_no_cluster() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("store");
        let file = dir.join(torngat_store::cluster::FILE);
        let e = open_store(data.path(), Cluster::Existing, 1)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not initialized"), "{e}");
        assert!(!file.exists());
        // Nothing was initialized: opening it again as a new cluster works from the start.
        let s = open_store(data.path(), Cluster::New, 1).await.unwrap();
        s.shutdown().await.unwrap();
        assert!(file.exists());
    }

    /// The uid of a store that was never initialized is not given to a new empty cluster by an
    /// opening that is not `init` or `restore`.
    #[tokio::test]
    async fn an_old_uid_is_not_given_to_a_new_empty_cluster() {
        use torngat_store::ClusterUid;
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("store");
        private_dir(&dir).unwrap();
        let uid = ClusterUid::from_bytes([7; 16]);
        uid.create(&dir).unwrap();
        let e = open_store(data.path(), Cluster::Existing, 1)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not initialized"), "{e}");
        assert_eq!(ClusterUid::read(&dir).unwrap(), Some(uid));
        // The store is still not initialized: a refused opening did not initialize it.
        let s = torngat_store::Store::open(
            &dir,
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        assert!(!s.raft().is_initialized().await.unwrap());
        s.shutdown().await.unwrap();
    }

    /// A start of the controller's services that waits on the cluster ([`NotYet`]) is tried again;
    /// the end of its membership ([`Ended`]) is not; anything else ends the daemon. A wait error
    /// that only survives as text (as a failed stop of the store once made of it) is no longer one.
    #[test]
    fn a_start_error_is_tried_again_only_when_it_waits_on_the_cluster() {
        let boxed = |s: &str| -> Box<dyn std::error::Error + Send + Sync> { s.into() };
        assert_eq!(
            after_start(&*not_yet(boxed("no leader known"))),
            AfterStart::Retry
        );
        assert_eq!(
            after_start(&Ended("its member record is removed".into())),
            AfterStart::Ended
        );
        assert_eq!(
            after_start(&*boxed("pki/controller.pem: No such file")),
            AfterStart::Fatal
        );
        let as_text = format!(
            "{} (stopping the store failed too: busy)",
            not_yet(boxed("no leader known"))
        );
        assert_eq!(after_start(&*boxed(&as_text)), AfterStart::Fatal);
    }

    /// A controller whose services cannot start for want of a leader (one voter of two, the other
    /// never there) is told to try again, and its store is still open and taking part in Raft for
    /// the next attempt, which waits on the cluster again: nothing of the attempt stopped it. (A
    /// store stopped between two attempts, as before, makes the next one fail for good: the check
    /// tells them apart.) The peer listener runs beside the attempts, started once per run.
    #[tokio::test(start_paused = true)]
    async fn a_start_that_waits_on_the_cluster_keeps_the_store_for_the_next_attempt() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        controller_data(d, &[1, 2]).await;
        let ca = Ca::generate().unwrap();
        private_dir(&d.join("pki")).unwrap();
        ca.save(&d.join("pki")).unwrap();
        let cfg = node_config(d).unwrap();
        let section = cfg.member.clone().unwrap();
        // Its agent, not reached here.
        let agent = Arc::new(
            program::Agent::unreachable(&d.join("agent.sock"), ca.cert_pem(), section.id).unwrap(),
        );
        let reports = program::Reports::default();
        member_key::MemberKey::load_or_make(d, section.id).unwrap();
        let (opened, ..) = open_member(d, &section, &cfg.name).await.unwrap();
        // Where its seam's sockets would be: none is bound while a start waits (#144 S2-6d).
        let seam = seam_sockets::SeamAt::Test(d.join("seam"));
        let program = torngat_seam::server::Program::new(torngat_seam::Mode::Services);
        let passed_on = Default::default();
        let attempt = || async {
            let desk = Default::default();
            let services = start_services(
                d,
                &cfg.name,
                (&agent, &reports),
                &opened,
                &desk,
                (&seam, program, &passed_on),
            );
            match services.await {
                // Started without a leader: neither a retry nor a failure.
                Ok(_) => (None, "started".to_string()),
                Err(e) => (Some(after_start(&*e)), e.to_string()),
            }
        };
        for _ in 0..2 {
            let (after, e) = attempt().await;
            assert_eq!(after, Some(AfterStart::Retry), "{e}");
            for which in [
                seam_sockets::SERVE,
                seam_sockets::SCHEDULE,
                seam_sockets::PLATFORM,
                seam_sockets::TENANT,
            ] {
                let socket = seam_sockets::socket_in(&d.join("seam"), which);
                assert!(!socket.exists(), "{which} bound while the start waits");
            }
        }
        assert!(opened.wired.store.raft().is_initialized().await.is_ok());
        opened.wired.store.shutdown().await.unwrap();
        let (after, e) = attempt().await;
        assert_eq!(after, Some(AfterStart::Fatal), "{e}");
    }

    /// The services of a controller answer the customers' calls that others pass on, from their start
    /// to their stop; and the peer listener of `run_controller` takes such calls, for that very desk (a
    /// scan of the source, so a signal).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_services_open_and_close_the_desk_of_the_calls_passed_on() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        controller_data(d, &[1]).await;
        let ca = Ca::generate().unwrap();
        private_dir(&d.join("pki")).unwrap();
        ca.save(&d.join("pki")).unwrap();
        let cfg = node_config(d).unwrap();
        let section = cfg.member.clone().unwrap();
        // Its agent, not reached here.
        let agent = Arc::new(
            program::Agent::unreachable(&d.join("agent.sock"), ca.cert_pem(), section.id).unwrap(),
        );
        let reports = program::Reports::default();
        let peer_key = member_key::MemberKey::load_or_make(d, section.id).unwrap();
        let (opened, ..) = open_member(d, &section, &cfg.name).await.unwrap();
        let store = &opened.wired.store;
        leader_known(store).await.unwrap();
        // What a start reads of a store that `init` made.
        let fingerprint = format!("torngatk1-sha256:{}", "ab".repeat(32));
        let keys = admin_keys_from(&fingerprint, ADMIN_KEY_NAME).unwrap();
        store
            .put(
                torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
                keys.encode().unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        torngat_controller::tpm_roots::write(store, &[])
            .await
            .unwrap();
        let level = torngat_controller::level::own().unwrap();
        torngat_members::level::write_first(store, level)
            .await
            .unwrap();
        let first = torngat_members::NewMember {
            node: cfg.name.clone(),
            kind: torngat_api::node::MemberKind::Controller,
            address: None,
            spki_sha256: peer_key.spki_sha256(),
        };
        torngat_members::init_first(store, first, time::OffsetDateTime::now_utc())
            .await
            .unwrap();
        let seam = seam_sockets::SeamAt::Test(d.join("seam"));
        let program = torngat_seam::server::Program::new(torngat_seam::Mode::Services);
        let passed_on = torngat_seam::passed_on::Desk::default();
        let desk = Default::default();
        let services = start_services(
            d,
            &cfg.name,
            (&agent, &reports),
            &opened,
            &desk,
            (&seam, program, &passed_on),
        );
        let services = services.await.unwrap();
        assert!(passed_on.answers().is_some());
        services.stop().await;
        assert!(passed_on.answers().is_none());
        opened.wired.store.shutdown().await.unwrap();

        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"))
                .unwrap();
        let run = item(code_of(&text), "\nasync fn run_controller(");
        for passes in [
            "seam_sockets::answers_passed_on(passed_on.clone())",
            ".with_customers(customers.clone())",
            "(&seam, program, &passed_on)",
        ] {
            assert!(run.contains(passes), "{passes}");
        }
    }

    /// Member 2's records: its own record in `own` (`Err`: one that cannot be read), and the id
    /// counter in `counter` (`Err`: a value that cannot be read; `None`: missing, as in a store made
    /// before the records were kept).
    fn member_rows(
        own: Option<Result<torngat_api::node::MemberState, ()>>,
        counter: Option<Result<u64, ()>>,
    ) -> torngat_members::Members {
        use torngat_api::node::MemberKind;
        let row = |key: torngat_store::Key, value: Vec<u8>| {
            (key, torngat_store::Versioned { revision: 3, value })
        };
        let own = own.map(|s| {
            let value = match s {
                Ok(state) => torngat_members::encode(&torngat_members::Record {
                    node: Name::new("c2").unwrap(),
                    kind: MemberKind::Controller,
                    state,
                    address: None,
                    spki_sha256: "ab".repeat(32),
                    since: time::OffsetDateTime::UNIX_EPOCH,
                    keys_sent: None,
                })
                .unwrap(),
                Err(()) => b"not a record".to_vec(),
            };
            row(torngat_members::record_key(2).unwrap(), value)
        });
        let counter = counter.map(|n| {
            let value = match n {
                Ok(n) => torngat_members::encode_next_id(n).unwrap(),
                Err(()) => b"not an id".to_vec(),
            };
            row(torngat_members::next_id_key().unwrap(), value)
        });
        torngat_members::Members::from_rows(own.into_iter().chain(counter))
    }

    /// What a start makes of `read` for member 2: `None` when the services start.
    fn at_start(
        read: Result<torngat_members::Members, torngat_peer::read::ReadError>,
    ) -> Option<AfterStart> {
        membership_at_start(read, 2).err().map(|e| after_start(&*e))
    }

    /// The member records end a controller's run only on definitive evidence: its record is
    /// `removed`, or it has none. Its record current: the services start. Its record that cannot
    /// be read, or the counter missing (a store made before the records were kept, not supported)
    /// or that cannot be read: tried again, never started on (fail closed). The first
    /// controller's id is not read: this controller being the one the store records as its first
    /// changes nothing.
    #[test]
    fn a_controller_s_membership_ends_only_as_its_records_say() {
        use torngat_api::node::MemberState::*;
        let rows = |own, counter| Ok(member_rows(own, counter));
        for state in [Adding, Learner, Ready, Voter, Removing] {
            assert_eq!(at_start(rows(Some(Ok(state)), Some(Ok(3)))), None);
        }
        for ended in [
            rows(Some(Ok(Removed)), Some(Ok(3))),
            rows(Some(Ok(Removed)), None),
            rows(Some(Ok(Removed)), Some(Err(()))),
            rows(None, Some(Ok(3))),
        ] {
            assert_eq!(at_start(ended), Some(AfterStart::Ended));
        }
        // No record of its own in a store that keeps records, though the store names it the first
        // controller: ended (the first controller's id decides nothing).
        let row = |key, value| (key, torngat_store::Versioned { revision: 3, value });
        let named = torngat_members::Members::from_rows([
            row(
                torngat_members::next_id_key().unwrap(),
                torngat_members::encode_next_id(3).unwrap(),
            ),
            row(
                torngat_members::first_key().unwrap(),
                torngat_members::encode_first(2).unwrap(),
            ),
        ]);
        assert_eq!(named.first().unwrap(), Some(2));
        assert_eq!(at_start(Ok(named)), Some(AfterStart::Ended));
        for unclear in [
            rows(Some(Err(())), Some(Ok(3))),
            rows(None, Some(Err(()))),
            rows(Some(Ok(Voter)), Some(Err(()))),
            rows(Some(Ok(Voter)), None),
            rows(None, None),
        ] {
            assert_eq!(at_start(unclear), Some(AfterStart::Retry));
        }
    }

    /// Role removal, RR-1: a cleared mark of this member under `platform/raft`, readable or not,
    /// changes nothing of a controller's start: its record current, the services start; removed,
    /// the run ends.
    #[test]
    fn a_cleared_mark_changes_nothing_of_a_controller_s_start() {
        use torngat_api::node::MemberKind;
        use torngat_api::node::MemberState::*;
        use torngat_members::cleared::{How, Mark, encode_mark, mark_key};
        let row = |key, value| (key, torngat_store::Versioned { revision: 3, value });
        let mark = encode_mark(&Mark::new(How::Forced, time::OffsetDateTime::UNIX_EPOCH)).unwrap();
        for (state, want) in [
            (Voter, None),
            (Ready, None),
            (Removing, None),
            (Removed, Some(AfterStart::Ended)),
        ] {
            let record = torngat_members::encode(&torngat_members::Record {
                node: Name::new("c2").unwrap(),
                kind: MemberKind::Controller,
                state,
                address: None,
                spki_sha256: "ab".repeat(32),
                since: time::OffsetDateTime::UNIX_EPOCH,
                keys_sent: None,
            })
            .unwrap();
            for value in [mark.clone(), b"not a mark".to_vec()] {
                let m = torngat_members::Members::from_rows([
                    row(torngat_members::record_key(2).unwrap(), record.clone()),
                    row(
                        torngat_members::next_id_key().unwrap(),
                        torngat_members::encode_next_id(3).unwrap(),
                    ),
                    row(mark_key(2).unwrap(), value),
                ]);
                assert_eq!(at_start(Ok(m)), want, "{state:?}");
            }
        }
    }

    /// A leader's refusal ends a controller's run only when it says this member is removed there;
    /// any other refusal (not a member, not in its membership, another cluster, another key, ...)
    /// or a read not made now is tried again, and a refusal followed by a read that shows its
    /// record current lets the services start.
    #[test]
    fn only_a_leader_s_refusal_as_removed_ends_a_controller_s_run() {
        use torngat_peer::auth::Refusal;
        use torngat_peer::dial::CallError;
        use torngat_peer::read::ReadError;
        let refused = |r: Refusal| {
            let s = r.status();
            Err(ReadError::Call(CallError::Status {
                id: 1,
                code: s.code(),
                message: s.message().to_string(),
            }))
        };
        for r in [
            Refusal::NotMember,
            Refusal::NotInMembership,
            Refusal::OtherCluster,
            Refusal::KeyChanged,
            Refusal::NotAllowed,
            Refusal::Unavailable,
            Refusal::Busy,
        ] {
            assert_eq!(
                at_start(refused(r.clone())),
                Some(AfterStart::Retry),
                "{r:?}"
            );
        }
        for not_now in [ReadError::NoLeader, ReadError::Call(CallError::Timeout(1))] {
            assert_eq!(at_start(Err(not_now)), Some(AfterStart::Retry));
        }
        assert_eq!(at_start(refused(Refusal::Removed)), Some(AfterStart::Ended));
        // A refusal at one attempt is tried again; the next attempt's read made, its record
        // current: the services start (no conclusion, `None`).
        assert_eq!(
            at_start(refused(Refusal::NotMember)),
            Some(AfterStart::Retry)
        );
        let current = member_rows(Some(Ok(torngat_api::node::MemberState::Voter)), Some(Ok(3)));
        assert_eq!(at_start(Ok(current)), None);
    }

    /// #564: a start that failed on a read not made now is tried again within a second, then a
    /// little later each time, at most [`START_SOON_MAX`] apart: the member records not read yet
    /// on this replica (its roster before its first read: the lab's "the member records cannot be
    /// read now", which held a hand-over's target without services for 30 s), no leader known to
    /// the read or within the wait for one ([`leader_not_known`]: a quorum lost for long), a leader
    /// that did not answer in time, answered `UNAVAILABLE` (its gate cannot read its records now,
    /// or the transport could not reach it) or answered that it no longer leads (a hand-over in
    /// progress, seen in the lab). A refusal by the leader (a protocol gap's `FAILED_PRECONDITION`
    /// included), and a start that waits on anything else, still wait [`START_RETRY`].
    #[test]
    fn a_read_not_made_now_at_start_is_tried_again_within_a_second() {
        use torngat_peer::auth::Refusal;
        use torngat_peer::dial::CallError;
        use torngat_peer::read::ReadError;
        let status = |r: Refusal| {
            let s = r.status();
            ReadError::Call(CallError::Status {
                id: 1,
                code: s.code(),
                message: s.message().to_string(),
            })
        };
        let start = |read: ReadError| membership_at_start(Err(read), 2).unwrap_err();
        let unavailable = start(ReadError::Call(CallError::Unavailable));
        assert_eq!(after_start(&*unavailable), AfterStart::Retry);
        let secs = |n| Duration::from_secs(n);
        let waits: Vec<_> = (0..6).map(|n| start_wait(&*unavailable, n)).collect();
        assert_eq!(
            waits,
            [secs(1), secs(2), secs(4), secs(4), secs(4), secs(4)]
        );
        for not_now in [
            ReadError::NoLeader,
            ReadError::NotVoter(1),
            ReadError::Call(CallError::Timeout(1)),
            ReadError::Call(CallError::NotMember(1)),
            status(Refusal::Unavailable),
            {
                // The leader asked no longer leads: a leader change in progress (#564, lab).
                let s = torngat_peer::read::not_leader_answer();
                ReadError::Call(CallError::Status {
                    id: 1,
                    code: s.code(),
                    message: s.message().to_string(),
                })
            },
        ] {
            let e = start(not_now);
            assert_eq!(start_wait(&*e, 0), secs(1), "{e}");
        }
        // A refusal by the leader: the wait it always had.
        // Another `FAILED_PRECONDITION` (a peer protocol gap) among them.
        let gap = torngat_peer::ProtocolGap { own: 2, theirs: 9 };
        for refused in [
            Refusal::NotMember,
            Refusal::NotInMembership,
            Refusal::Busy,
            Refusal::Protocol(gap),
        ] {
            let e = start(status(refused));
            for n in [0, 3] {
                assert_eq!(start_wait(&*e, n), START_RETRY, "{e}");
            }
        }
        // No leader known within the wait for one (after a long loss of quorum): as a read with
        // no leader.
        use openraft::metrics::WaitError;
        let waited = leader_not_known(Box::new(WaitError::Timeout(
            secs(30),
            "a leader known".into(),
        )));
        assert_eq!(after_start(&*waited), AfterStart::Retry);
        assert_eq!(start_wait(&*waited, 0), secs(1));
        // Raft shutting down (a storage fault): not a leader to wait for; its wait and its text
        // as before.
        let down = leader_not_known(Box::new(WaitError::ShuttingDown));
        assert_eq!(after_start(&*down), AfterStart::Retry);
        assert_eq!(start_wait(&*down, 0), START_RETRY);
        assert_eq!(down.to_string(), WaitError::ShuttingDown.to_string());
        // A start that waits on something other than a read: as before too.
        let unreadable = not_yet("this controller's member record cannot be read".into());
        assert_eq!(start_wait(&*unreadable, 0), START_RETRY);
    }

    /// A stop signal counted while one stage of a controller's run hands over to the next is seen
    /// by the next, made after it came (a listener made for each stage would miss it); the stop
    /// sequence after a signal waits for a second one.
    #[tokio::test(start_paused = true)]
    async fn a_stop_signal_between_two_stages_is_not_lost() {
        let (count, counted) = tokio::sync::watch::channel(0u32);
        let stops = Stops(counted);
        let within = |f| tokio::time::timeout(Duration::from_secs(1), f);
        count.send_modify(|n| *n += 1);
        within(stops.reached(1)).await.unwrap();
        assert!(within(stops.reached(2)).await.is_err());
        count.send_modify(|n| *n += 1);
        within(stops.reached(2)).await.unwrap();
    }

    /// A controller's run whose store cannot be opened (`open_member` fails, the agent already
    /// running) waits for the agent's running formats before it ends, with the open's error, and
    /// no format starts any more; a stop signal, or the limit, cuts that wait short, as in the
    /// run's usual stop: the first signal when the stop was not started by one, the second after
    /// a first.
    #[tokio::test]
    async fn a_run_whose_store_cannot_open_waits_for_running_formats() {
        use torngat_agent::storage::formats::NotStarted;
        let volume = |n: u8| {
            serde_json::from_str(&format!("\"0190a0b0-c0d0-7e00-8f00-0000000000{n:02x}\"")).unwrap()
        };
        let failed =
            || -> Box<dyn std::error::Error + Send + Sync> { "the store cannot be opened".into() };
        let pending = |r: Result<Res<()>, tokio::time::error::Elapsed>| r.is_err();
        let (count, counted) = tokio::sync::watch::channel(0u32);
        let stops = Stops(counted);
        // It waits for the running format, then ends with the open's error; none starts after.
        let f = Formats::default();
        let running = f.start(volume(1)).unwrap();
        {
            let stop = stop_after_open_failure(failed(), &stops, &f, STOP_LIMIT);
            tokio::pin!(stop);
            assert!(pending(
                tokio::time::timeout(Duration::from_millis(100), &mut stop).await
            ));
            drop(running);
            let ended = tokio::time::timeout(Duration::from_secs(5), &mut stop)
                .await
                .unwrap();
            assert_eq!(ended.unwrap_err().to_string(), "the store cannot be opened");
        }
        assert_eq!(f.start(volume(2)).unwrap_err(), NotStarted::Stopping);
        // A format that never ends: the limit ends the wait.
        let g = Formats::default();
        let _running = g.start(volume(3)).unwrap();
        let ended = tokio::time::timeout(
            Duration::from_secs(5),
            stop_after_open_failure(failed(), &stops, &g, Duration::from_millis(50)),
        )
        .await
        .unwrap();
        assert_eq!(ended.unwrap_err().to_string(), "the stop took too long");
        // A stop not started by a signal (none counted yet, on a count of its own): the first
        // signal ends the wait with the open's error (#235).
        let (unsignalled_count, unsignalled) = tokio::sync::watch::channel(0u32);
        let unsignalled = Stops(unsignalled);
        let k = Formats::default();
        let _running = k.start(volume(5)).unwrap();
        let stop = stop_after_open_failure(failed(), &unsignalled, &k, STOP_LIMIT);
        tokio::pin!(stop);
        assert!(pending(
            tokio::time::timeout(Duration::from_millis(100), &mut stop).await
        ));
        unsignalled_count.send_modify(|n| *n += 1);
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut stop)
            .await
            .unwrap();
        assert_eq!(ended.unwrap_err().to_string(), "the store cannot be opened");
        // After a first stop signal, a second one ends the wait with the open's error.
        count.send_modify(|n| *n += 1);
        let h = Formats::default();
        let _running = h.start(volume(4)).unwrap();
        let stop = stop_after_open_failure(failed(), &stops, &h, STOP_LIMIT);
        tokio::pin!(stop);
        assert!(pending(
            tokio::time::timeout(Duration::from_millis(100), &mut stop).await
        ));
        count.send_modify(|n| *n += 1);
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut stop)
            .await
            .unwrap();
        assert_eq!(ended.unwrap_err().to_string(), "the store cannot be opened");
    }

    /// A stop signal counted before the run's stop is built makes it a signal's stop, whichever
    /// ending the select took (here the report's to the agent, ended at the same time): its stop sequence is cut
    /// short only by a second signal. Without a signal, another ending's stop is cut short by the
    /// first.
    #[tokio::test]
    async fn a_signal_counted_makes_the_stop_a_signal_s_whichever_ending_won() {
        let data = tempfile::tempdir().unwrap();
        controller_data(data.path(), &[1]).await;
        let store = torngat_store::Store::open(
            &member::store_dir(data.path()),
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        let pending = || tokio::spawn(std::future::pending::<()>());
        let never_leaves = || tokio::spawn(std::future::pending::<Res<&'static str>>());
        for (signals, by_signal) in [(1u32, true), (0, false)] {
            let (_count, counted) = tokio::sync::watch::channel(signals);
            let stops = Stops(counted);
            // The select picks among the ready endings at random: tried often enough to take the
            // report's while a signal is counted.
            for _ in 0..32 {
                let mut reporter = tokio::spawn(async {});
                while !reporter.is_finished() {
                    tokio::task::yield_now().await;
                }
                let (mut leave, mut peer_renewer) = (never_leaves(), pending());
                let mut lineage = never_leaves();
                let mut ending = Ending {
                    stops: &stops,
                    reporter: &mut reporter,
                    leave: &mut leave,
                    lineage: &mut lineage,
                    peer_renewer: &mut peer_renewer,
                    store: &store,
                };
                let stop = ending.any().await;
                assert_eq!(stop.by_signal, by_signal, "{:?}", stop.result.err());
            }
        }
        store.shutdown().await.unwrap();
    }

    /// Code review N2 (#234, 10c round 1): a first round that ends untold (the controller stood
    /// down: `lineage` returned and dropped its sender) never lets the services start: the run's
    /// ending is waited for; an ending already there is taken before a first round done; a first
    /// round done, or one past its bound, starts the services.
    #[tokio::test]
    async fn the_services_never_start_after_a_controller_stood_down() {
        let bound = Duration::from_secs(5);
        let (first, done) = tokio::sync::oneshot::channel::<()>();
        drop(first);
        let ending = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            "stood down"
        };
        assert_eq!(
            after_first_round(done, bound, ending).await,
            Some("stood down")
        );

        let (first, done) = tokio::sync::oneshot::channel::<()>();
        first.send(()).unwrap();
        assert_eq!(
            after_first_round(done, bound, async { "ended" }).await,
            Some("ended")
        );

        let (first, done) = tokio::sync::oneshot::channel::<()>();
        first.send(()).unwrap();
        let never = std::future::pending::<&str>();
        assert_eq!(after_first_round(done, bound, never).await, None);

        let (_first, done) = tokio::sync::oneshot::channel::<()>();
        let never = std::future::pending::<&str>();
        let short = Duration::from_millis(50);
        assert_eq!(after_first_round(done, short, never).await, None);
    }

    #[test]
    fn replaced_files_have_temp_files_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let pem = dir.path().join("controller.pem");
        let key = dir.path().join("controller.key");
        // Something in the way of a temp file shared by the two (`controller.tmp`).
        std::fs::create_dir(dir.path().join("controller.tmp")).unwrap();
        replace_private(&pem, b"cert").unwrap();
        replace_private(&key, b"key").unwrap();
        replace_private(&pem, b"cert 2").unwrap();
        assert_eq!(std::fs::read(&pem).unwrap(), b"cert 2");
        assert_eq!(std::fs::read(&key).unwrap(), b"key");
        assert!(!dir.path().join("controller.pem.tmp").exists());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
