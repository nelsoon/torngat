//! The seam between the controller program and the serving program (#144 step 2, S2-2;
//! docs/ARCHITECTURE.md, "The controller's three programs").
//!
//! The serving code (the API, the control endpoint's handlers, the node index, the sync streams)
//! reaches the store only through a [`Seam`], the serving program's handle, and never through
//! `torngat_store::Store` (`the_serving_side_calls_no_store_but_through_the_seam`,
//! `crates/torngatd/tests/store_sides.rs`). Each call is checked against the caller's lists of
//! key prefixes before anything is read or written ([`SERVING_READS`], [`SERVING_WRITES`]): a key
//! or a prefix outside them is refused ([`StoreError::Refused`]), never filtered, and the refusal
//! is logged. A transaction's conditions are checked against the read list, its operations
//! against the write list, all before it is sent: one key outside makes the whole of it refused.
//!
//! The writes the lists leave out are the controller program's named operations
//! ([`operations`]), which check their evidence themselves on the controller program's side:
//! `Volume.DestroyKey`, `Node.RenewalToken`, `Node.Remove` (owner's decisions Q320 a, Q322 a,
//! Q323 a, Q331 a, Q332 a on #144); and, through the implementation a handle is given
//! ([`Operations`], [`Seam::with_operations`]), the two that sign, `Node.RenewCertificate` and
//! `Member.FirstCertificates` (S2-3a-1, owner's decisions Q363 a, Q365 c, Q366 a), and the
//! join's five, `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume` and
//! `Join.RenewWithToken` (S2-3a-2, owner's decisions Q371 a, Q372 a), and `Server.Certificate`
//! (Q364 c: a voter's own server certificates, from a CSR; no leadership asked); and, through the
//! implementation every controller's handle is given ([`PlatformKeyOperations`],
//! [`Seam::with_platform_key_operations`]), the one that uses the platform key, `Volume.Key`
//! (S2-3b, owner's decisions Q363 a, Q365 c, Q367 a); and, through the implementation the API's
//! handle is given ([`BackupOperations`], [`Seam::with_backup_operations`]), `Backup.Make`
//! (S2-5c, Q383 c); and, as plain functions like the three of
//! S2-2, the six on member records, `Members.Create`, `Members.MarkRemoving`, `Members.Renew`,
//! `Members.SetAddress`, `Members.MakeController` and `Members.EndWait`, and `AdminKeys.Replace`
//! and `Level.Hold` (#144 S2-3c). Each method of
//! the handle for them takes and answers plain data: no store, no closure, no key. No method of
//! the handle gives the store or Raft itself.
//!
//! In one process until S2-6 runs the programs apart. The seam's store calls (S2-5b), its
//! operations (S2-5c) and the eight of S2-3c (S2-5d) can already be spoken over a Unix socket:
//! [`server`] answers each call that comes in by a call of this handle, so the checks here are the
//! server's, and [`client`] gives the serving code the same calls on the other side. Since S2-5d
//! the client is the handle's second form ([`Seam::connected`]): the serving code compiles against
//! one type and runs over either; the running controller keeps the first until S2-6.
//!
//! Since S2-4a the handle has its second caller, the scheduling program's ([`Seam::scheduling`],
//! [`Caller::Scheduling`]): its own lists ([`SCHEDULING_READS`], [`SCHEDULING_WRITES`]), no local
//! get, no operation that uses a key or signs, one question to the controller program
//! ([`SchedulingQuestions`], owner's decision Q459 a), and three calls of its own,
//! [`Seam::lead_token`], [`Seam::barrier`] and [`Seam::transact_in`], the last two behind a fence
//! ([`Fence`], Q402 a). The controller's scheduling code runs on it since S2-4b. Since S2-5d-3
//! (protocol 5) it has its socket too: a client is made for one caller
//! ([`client::Config::caller`]), and the handle over it ([`Seam::connected`]) makes the scheduling
//! caller's calls across the socket, the fence staying behind the server's handle of the first
//! form.

#![forbid(unsafe_code)]

pub mod allocations;
pub mod bounds;
pub mod channel;
pub mod client;
mod customers_write;
mod fence;
pub mod heard;
pub mod holds;
pub mod in_folder;
mod issued;
mod ledger;
mod local;
mod on_node;
pub mod operations;
mod organization_state;
mod platform_images;
pub mod project_key;
pub mod provider_secret;
pub mod quotas;
pub mod record;
pub mod relay;
mod remove_instance;
mod scheduler_state;
pub mod server;
#[cfg(feature = "test-util")]
pub mod testing;
mod watch;
pub mod wire;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use openraft::async_runtime::WatchReceiver as _;
use time::OffsetDateTime;
use torngat_api::compute::{Instance, InstancePhase};
use torngat_api::iam::Node;
use torngat_api::node::MemberKind;
use torngat_api::operation::OperationError;
use torngat_api::{Name, Scope};
use torngat_members::Record;
use torngat_members::cleared::Mark;
use torngat_members::leader::{Read, ReadIndexError, ReadIndexed};
use torngat_members::level::Stored as LevelStored;
use torngat_pki::ServerRole;
use torngat_store::{
    Condition, FailedCondition, GroupView, Key, KeyError, Kv, LeadToken, Leadership, Listed,
    NodeId, Operation, Precondition, Prefix, ReadSet, Rows, SetRead, Store, StoreError,
    Transaction, TypeConfig, Unconfirmed, Versioned,
};
use uuid::Uuid;

use crate::customers_write::Written;
use crate::ledger::Adds;

pub use fence::{Fence, REMEMBERED_RUNS, Run};
pub use issued::NewUid;
pub use ledger::{Quota, QuotaAsk, QuotaUse};
pub use on_node::{compute_removal, on_node};
pub use operations::{
    AdminKey, AdminKeys, AskLeader, BACKUP_BUSY, BackupFuture, BackupOperations, BootQuote,
    Certificate, Challenge, EndWait, FileKeyJoin, FirstCertificates, FromLeader, KeyFuture,
    OpError, OpFuture, Operations, PlatformKeyOperations, Proof, ProviderAt,
    ProviderSecretOperations, SealedBackup, Secret, ServerCertificates, TpmAnswer, TpmJoin,
    VolumeKeyAnswer, VolumeKeyRecord,
};
pub use remove_instance::remove_instance;
pub use scheduler_state::SchedulerSays;
pub use watch::{Toward, Watch};

/// Most conditions of a [`Proof`]: those of a write but one, the operation's own.
const MOST_PROOF: usize = torngat_store::MAX_CONDITIONS - 1;

/// Where the operation `id` ([`torngat_api::Operation`]) is stored: under its owner `scope`, a
/// project or the platform. The API and the controller both take the key from here.
pub fn operation_key(scope: &Scope, id: Uuid) -> Result<Key, KeyError> {
    let id = id.hyphenated().to_string();
    let mut segs = vec!["operations"];
    segs.extend(scope.segments());
    segs.push(&id);
    Key::new("ops", segs)
}

/// Whether what is said of `i` is of its present generation, or of nothing before it: it is on no node, or
/// was never changed.
pub fn is_said_of_now(i: &Instance) -> bool {
    let of = i.metadata.generation;
    i.status.node.is_none() || of <= 1 || i.status.observed_generation >= of
}

/// The error that ends an open operation of `i`, and a start or a stop asked of it now, if its node says
/// that it failed. The API and the controller both take it from here.
pub fn failure(i: &Instance) -> Option<OperationError> {
    (i.status.phase == InstancePhase::Failed).then(|| OperationError {
        code: "INTERNAL".into(),
        reason: None,
        message: (i.status.message.clone()).unwrap_or_else(|| "instance failed".into()),
    })
}

/// Where the state key ([`torngat_api::tenancy::StateKey`]) of the organization, folder or project
/// `of` is stored: which object has the name now. The API writes it; the API and the controller both
/// take the key from here. The platform has none: nothing is at the key this gives for it.
pub fn tenancy_state_key(of: impl Into<Node>) -> Result<Key, KeyError> {
    let of = &of.into();
    let segs = match of {
        Node::Organization { org } => vec!["organizations", org.as_str()],
        of => of.segments(),
    };
    Key::new("tenancy", ["state"].into_iter().chain(segs))
}

/// Who calls the controller program through a seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The serving program (`torngatd serve`, user `torngat-serving`).
    Serving,
    /// The scheduling program (`torngatd schedule`, user `torngat-scheduling`; #144 S2-4): the
    /// leader's passes over resources.
    Scheduling,
    /// The customers' API (`torngatd tenant`, user `torngat-tenant`; #571).
    Tenant,
    /// The operators' program (`torngatd platform`, user `torngat-platform`; #571), which serves
    /// nothing yet: until it does, the operators' API is the serving program's work.
    Platform,
}

impl Caller {
    /// What it may read: a get, a list, a read of prefixes, a watch, a transaction's conditions.
    pub fn reads(self) -> &'static List {
        match self {
            Caller::Serving => &SERVING_READS,
            Caller::Scheduling => &SCHEDULING_READS,
            Caller::Tenant => &TENANT_READS,
            Caller::Platform => &PLATFORM_READS,
        }
    }

    /// What it may write: a put, a delete, a transaction's operations.
    pub fn writes(self) -> &'static List {
        match self {
            Caller::Serving => &SERVING_WRITES,
            Caller::Scheduling => &SCHEDULING_WRITES,
            Caller::Tenant => &TENANT_WRITES,
            Caller::Platform => &PLATFORM_WRITES,
        }
    }

    /// What it may delete and not put, beside [`Caller::writes`].
    pub fn deletes_only(self) -> &'static List {
        match self {
            Caller::Serving | Caller::Scheduling | Caller::Tenant => &NOTHING,
            Caller::Platform => &PLATFORM_DELETES_ONLY,
        }
    }

    /// Whether what it writes is what customers ask, so that it is checked against their quotas. What the
    /// platform does by itself is not: it must go on over a limit too.
    pub(crate) fn writes_for_customers(self) -> bool {
        match self {
            Caller::Tenant => true,
            // Volumes of instances and images that were let in, and what becomes of them.
            Caller::Scheduling => false,
            // The nodes' reports, and the operators' API until it has a program.
            Caller::Serving => false,
            // Of the organizations it writes in the platform's own alone, which has no limit.
            Caller::Platform => false,
        }
    }

    /// What it may read from this replica's copy without asking the leader
    /// ([`Seam::local_get`]): exact keys.
    pub fn local_gets(self) -> &'static [&'static str] {
        match self {
            // Each checks an administrator key, on a member that does not lead too.
            Caller::Serving | Caller::Tenant | Caller::Platform => SERVING_LOCAL_GETS,
            Caller::Scheduling => &[],
        }
    }

    /// The server certificates it may ask for ([`Seam::server_certificate`]): those of the
    /// listeners its program has. The serving program has the node-facing endpoints and, until the
    /// operators' API has a program, its listeners (#571).
    pub fn server_roles(self) -> &'static [ServerRole] {
        match self {
            Caller::Serving => &[ServerRole::Controller, ServerRole::Platform],
            Caller::Scheduling => &[],
            Caller::Tenant => &[ServerRole::Api],
            Caller::Platform => &[ServerRole::Platform],
        }
    }
}

/// What the serving program runs for its controller program (`Describe`, protocol 6, #144
/// S2-6b): across the socket it must be said, as in one process the function that starts the
/// serving code says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The services: the API, the control and join endpoints (a voter, or the first controller,
    /// whose keys' side started).
    Services,
    /// The API of a member without the services only: a standby, or a controller member before it
    /// holds the keys a leader needs.
    NoServices,
}

/// A list of key prefixes, by whole segments (`platform/nodes` holds `platform/nodes/n1`, not
/// `platform/nodesx`): a key is on it when it lies under one of `allowed` and under none of `but`. In
/// a prefix of `allowed`, `*` is any one segment; the operators' lists alone have one.
#[derive(Debug)]
pub struct List {
    pub allowed: &'static [&'static str],
    pub but: &'static [&'static str],
}

/// Whether `path` is `rule` or lies under it, by whole segments; `*` in `rule` is any one segment.
fn under(path: &str, rule: &str) -> bool {
    let mut path = path.split('/');
    rule.split('/')
        .all(|r| path.next().is_some_and(|p| r == "*" || r == p))
}

/// The call of [`Seam::renew_certificate`].
const RENEWAL: &str = "NodeRenewCertificate";

impl List {
    /// Whether the key `key` is on the list.
    pub fn holds_key(&self, key: &str) -> bool {
        self.allowed.iter().any(|a| under(key, a)) && !self.but.iter().any(|b| under(key, b))
    }

    /// Whether every key under `prefix` is on the list. A prefix wider than the list (`platform`
    /// for `platform/nodes`) or with a key of `but` under it (`platform/settings`) is not: such a
    /// read is refused, never cut down to what the list holds.
    pub fn holds_prefix(&self, prefix: &str) -> bool {
        self.allowed.iter().any(|a| under(prefix, a))
            && !self
                .but
                .iter()
                .any(|b| under(prefix, b) || under(b, prefix))
    }
}

/// What the serving program may read (owner's decisions on #144: the planned list of S2-1, with
/// `platform/bootchecks` (Q323's node removal reads it, and the API's member grant) and, of
/// `platform/raft`, the member view's four parts (Q324 a)). Not `keys/`, not the recovery record
/// (`platform/raft/recovery`), not the TPM vendor roots (`platform/settings/tpmroots`) nor a former
/// version's admin token (`platform/settings/admintoken`).
///
/// `platform/raft/peerkeys` is read for two things only: `Register` chooses a member's removal
/// step from its own pin (`takes_a_removal_step`), and the node index puts the leader's pinned
/// peer key (the SHA-256 of its public key, not a secret) in the instruction a joining member
/// gets.
///
/// Of `iam`, organizations' identity providers and what is left of deleted ones (#557), and the
/// platform's, here and in [`SERVING_WRITES`]. The API's gate decides with them, with the role
/// bindings beside them and with the platform's state key (`iam/platform/state`, #556).
///
/// Of `holds`, the operator's suspensions, in force and resumed, and `platform/holdnotes`, the operator's
/// notes on them (#552), here and in [`SERVING_WRITES`].
pub const SERVING_READS: List = List {
    allowed: &[
        "compute",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/gone/platform",
        "iam/orgs",
        "iam/platform",
        "images",
        "network",
        "ops",
        "storage",
        "platform/bootchecks",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/nodeidentities",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/raft/cleared",
        "platform/raft/first",
        "platform/raft/members",
        "platform/raft/nextid",
        "platform/raft/peerkeys",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/synchistory",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects",
        "tenancy",
    ],
    but: &["platform/settings/admintoken", "platform/settings/tpmroots"],
};

/// What the serving program may write (the planned list of S2-1; owner's decision Q331 a: no
/// exception). Nothing under `keys/`, `platform/nodeidentities`, `platform/bootchecks`,
/// `platform/raft`, nor the administrator keys and the level: those go through the controller
/// program's operations. Not `iam/platform/bindings` either: a role binding there makes an operator,
/// and no route writes one yet (#556).
pub const SERVING_WRITES: List = List {
    allowed: &[
        "compute",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/gone/platform",
        "iam/orgs",
        "iam/platform/providerchange",
        "iam/platform/providers",
        "iam/platform/state",
        "images",
        "network",
        "ops",
        "storage",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/synchistory",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects",
        "tenancy",
    ],
    but: &[
        "platform/settings/adminkeys",
        "platform/settings/admintoken",
        "platform/settings/level",
        "platform/settings/tpmroots",
    ],
};

/// What the scheduling program may read (owner's decisions on #144, final after Q459 a and
/// Q460 b; spec-144-s2-4 3.5): the resources it places and their nodes, pools, removals, provider
/// networks and volume types. No `keys/`: whether a volume's key was destroyed is the one question
/// it asks the controller program ([`Seam::volume_key_destroyed`]).
pub const SCHEDULING_READS: List = List {
    allowed: &[
        "compute",
        "holds/orgs",
        "images",
        "network",
        "ops",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/storagepools",
        "platform/volumetypes",
        "storage",
    ],
    but: &[],
};

/// What the scheduling program may write: its read list but the provider networks and the volume
/// types, which it reads only. `network/` holds the provider networks' address allocations, in
/// records of their own (#144 S2-4n, Q460 b).
pub const SCHEDULING_WRITES: List = List {
    allowed: &[
        "compute",
        "images",
        "network",
        "ops",
        "platform/nodes",
        "platform/roleremovals",
        "platform/storagepools",
        "storage",
    ],
    but: &[],
};

/// What the customers' API may read (#571): what is under an organization, and of the platform the
/// volume types and provider networks customers use, the limits of an image, and the administrator
/// keys while its listener takes one. Of the quotas the limits of projects (`quotas/projects`, #145),
/// which an organization sets itself, and not its own. No node, no pool, no member, no join token, no
/// other setting, and not what the creates of organizations asked (`tenancy/requests`). A platform image it reads cut
/// to what the catalog shows, by a get and a list alone ([`platform_images`]). The operator's suspensions
/// (`holds/orgs`, #552) too: the gate decides with them, and no project is deleted while one is on it.
/// A read off it is refused, so a customers' route that needs more is seen in its test, and the list
/// is not widened for it without the owner.
pub const TENANT_READS: List = List {
    allowed: &[
        "compute/orgs",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/orgs",
        "network/orgs",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "platform/providernetworks",
        "platform/settings/adminkeys",
        "platform/settings/images",
        "platform/volumetypes",
        "quotas/projects",
        "storage/orgs",
        "tenancy/organizations",
        "tenancy/orgs",
        "tenancy/state/organizations",
        "tenancy/state/orgs",
    ],
    but: &[],
};

/// What the customers' API may write (#571): nothing of the platform, and in the keyspaces of
/// resources nothing outside `orgs` (no platform image, no allocation of a provider network). Nothing
/// of the platform's own organization either (`torngat_api::tenancy::SYSTEM_ORGANIZATION`, #553),
/// which the operators' API serves. That one it can still read: a key left out of the reads under
/// `compute/orgs` would refuse every read of that prefix.
pub const TENANT_WRITES: List = List {
    allowed: &[
        "compute/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/orgs",
        "network/orgs",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "quotas/projects",
        "storage/orgs",
        "tenancy/organizations",
        "tenancy/orgs",
        "tenancy/state/organizations",
        "tenancy/state/orgs",
    ],
    but: &[
        "compute/orgs/system",
        "iam/gone/orgs/system",
        "iam/orgs/system",
        "images/orgs/system",
        "network/orgs/system",
        "ops/imagerequests/orgs/system",
        "ops/operations/orgs/system",
        "ops/requests/orgs/system",
        "ops/volumerequests/orgs/system",
        "quotas/projects/system",
        "storage/orgs/system",
        "tenancy/organizations/system",
        "tenancy/orgs/system",
        "tenancy/state/organizations/system",
        "tenancy/state/orgs/system",
    ],
};

/// What the operators' API may read (#571): the platform's records, and every customer's resources,
/// as the delete of a pool, of a volume type or of a node looks for what uses it. Not the node
/// index's history nor the members' key pins, which the node-facing side alone uses.
pub const PLATFORM_READS: List = List {
    allowed: &[
        "compute",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/gone/platform",
        "iam/orgs",
        "iam/platform",
        "images",
        "network",
        "ops",
        "platform/bootchecks",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/nodeidentities",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/raft/cleared",
        "platform/raft/first",
        "platform/raft/members",
        "platform/raft/nextid",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects/system",
        "storage",
        "tenancy",
    ],
    but: &["platform/settings/admintoken", "platform/settings/tpmroots"],
};

/// What the operators' API may write (#571): the platform's records but those the controller
/// program's operations write, the platform's identity providers with its state key (not its role
/// bindings, as [`SERVING_WRITES`] says), its images with their operations, organizations' own records, states and
/// creates' request ids, and the suspensions with their notes (#552). No customer's resource, and of a
/// project its state key alone, for a suspension: the rest it reads only. Of who may do what in an
/// organization, the codes of the super admin accounts (#557), not the accounts, and what support asks for
/// (#552), which gives nothing: no identity provider, no role binding, no deny rule.
/// All of the platform's own organization (#553), which it alone serves.
pub const PLATFORM_WRITES: List = List {
    allowed: &[
        "compute/orgs/system",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/platform",
        // What support asks an organization for (#552): it gives nothing, as only the organization's
        // approval does.
        "iam/orgs/*/supportrequests",
        "iam/orgs/system",
        "iam/platform/providerchange",
        "iam/platform/providers",
        "iam/platform/state",
        "images/images",
        "images/orgs/system",
        "network/orgs/system",
        "ops/imagerequests/orgs/system",
        "ops/operations/orgs/system",
        "ops/operations/platform",
        "ops/requests/orgs/system",
        "ops/volumerequests/orgs/system",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects/system",
        "storage/orgs/system",
        "tenancy/organizations",
        "tenancy/orgs/system",
        "tenancy/requests",
        "tenancy/state/organizations",
        // A project's, only to put it again as it is, beside a suspension of it (#552): the list says where,
        // [`organization_state`] that nothing else is taken. Not a folder's.
        "tenancy/state/orgs/*/projects",
        "tenancy/state/orgs/system",
    ],
    but: SERVING_WRITES.but,
};

/// What the operators' API may delete and never put (#571): what a deleted organization left (its
/// operations, request records, providers and grants, and entries of its folders' lists that were of no
/// project, [`in_folder`]), and the record of a deleted provider network's allocations.
pub const PLATFORM_DELETES_ONLY: List = List {
    allowed: &[
        "iam/gone/orgs",
        "iam/orgs",
        "network/allocations",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "tenancy/orgs/*/infolder",
    ],
    but: &[],
};

/// The list of nothing.
const NOTHING: List = List {
    allowed: &[],
    but: &[],
};

/// What the serving program, and each side of the API, may read from its replica's copy without the
/// leader: the administrator keys, for the API's check on a member that does not lead
/// (SECURITY-NOTES, the local reads).
pub const SERVING_LOCAL_GETS: &[&str] = &["platform/settings/adminkeys"];

/// The scheduler's state as the leader's scheduling side last told it, for `status.scheduler` on
/// its own node (#157 PR B2, owner's decision Q361 a). Memory only: never stored, no store call. The
/// scheduling program sends each change of it ([`SchedulerStatusHandle::changes`]) to the controller
/// program ([`client::Client::report_scheduler`], #571 AS-3). Empty on a controller whose scheduler
/// does not lead. Clones share the state.
#[derive(Debug, Clone)]
pub struct SchedulerStatusHandle(
    std::sync::Arc<tokio::sync::watch::Sender<Option<torngat_api::node::SchedulerStatus>>>,
);

impl Default for SchedulerStatusHandle {
    fn default() -> Self {
        Self(std::sync::Arc::new(tokio::sync::watch::Sender::new(None)))
    }
}

impl SchedulerStatusHandle {
    /// Tells the state now (`None`: this controller's scheduler does not lead).
    pub fn set(&self, status: Option<torngat_api::node::SchedulerStatus>) {
        self.0.send_if_modified(|s| {
            let changed = *s != status;
            *s = status;
            changed
        });
    }

    /// The state last told.
    pub fn get(&self) -> Option<torngat_api::node::SchedulerStatus> {
        self.0.borrow().clone()
    }

    /// The state, and a wait for each change of it (#144 S2-8a): a receiver whose `changed`
    /// completes when a [`SchedulerStatusHandle::set`] changed it since it was last seen.
    pub fn changes(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<torngat_api::node::SchedulerStatus>> {
        self.0.subscribe()
    }
}

/// An instance that is on a node, as [`InstancesByNode`] tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Where it is stored: its organization, its project and its name.
    pub key: Key,
    pub has_disks: bool,
}

/// The instances on some nodes, by the node's name, a node without any left out; `None`: whoever keeps
/// them cannot tell now.
type Told = Option<std::collections::BTreeMap<torngat_api::Name, Vec<Placed>>>;
type Tells = dyn Fn(Vec<torngat_api::Name>) -> std::pin::Pin<Box<dyn Future<Output = Told> + Send>>
    + Send
    + Sync;

/// Asks the serving program's node index which instances are on a node, for what the API shows of a
/// removal of `compute`: memory only, no list of the store's instances. Nobody answers until the control
/// service that keeps the index runs ([`InstancesByNode::told_by`]), nor in a program without one.
/// Clones share it.
#[derive(Clone, Default)]
pub struct InstancesByNode(std::sync::Arc<std::sync::OnceLock<Box<Tells>>>);

impl std::fmt::Debug for InstancesByNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InstancesByNode")
    }
}

impl InstancesByNode {
    /// Has `tells` answer from now on. Only the first is kept.
    pub fn told_by<F>(&self, tells: impl Fn(Vec<torngat_api::Name>) -> F + Send + Sync + 'static)
    where
        F: Future<Output = Told> + Send + 'static,
    {
        let _ = self.0.set(Box::new(move |nodes| Box::pin(tells(nodes))));
    }

    /// The instances on each of `nodes`, by the node's unique id (#181), with every write in it that was
    /// answered before the call. `None`: it cannot be told now, or a record that could say otherwise does
    /// not decode; the store then says it.
    pub async fn on(&self, nodes: Vec<torngat_api::Name>) -> Told {
        self.0.get()?(nodes).await
    }
}

/// A program's handle on the store, the serving program's or, since S2-4a, the scheduling
/// program's ([`Seam::scheduling`]): every call checked against its caller's lists first.
///
/// One type, two forms (#144 S2-5d): the store in the controller program's process (`Here`,
/// [`Seam::serving`], [`Seam::scheduling`]), whose calls are checked here; or the seam's client
/// ([`Seam::connected`]), which holds no store, checks no list of keys itself and is given no
/// operation of its own: each of its calls is checked by the first form behind the seam's server.
/// Both forms check the caller's list of calls (the one its socket serves) before anything is
/// sent, so a call of another caller's is refused alike (`Refused`) in either. The running
/// controller uses the first form until S2-6.
#[derive(Clone)]
pub struct Seam {
    caller: Caller,
    form: Form,
    /// The uids this handle was given and its creates did not use ([`Seam::new_uid`]).
    spares: issued::Spares,
}

#[derive(Clone)]
enum Form {
    /// Shared: the handle is cloned for every call the server serves.
    Here(Arc<Here>),
    There(client::Client),
}

/// The first form: the store, and what the controller program gives the handle beside it.
#[derive(Clone)]
struct Here {
    store: Store,
    /// The node of the controller this handle serves, which [`Seam::remove_node`] and
    /// [`Seam::renewal_token`] refuse; the one source of it for the API ([`Seam::node`]).
    node: Option<Name>,
    /// The controller program's operations that sign, the join's among them ([`Operations`]),
    /// on a controller that holds the CA.
    operations: Option<Arc<dyn Operations>>,
    /// The controller program's operation that uses the platform key, `Volume.Key`
    /// ([`PlatformKeyOperations`]), on every controller's handle.
    platform: Option<Arc<dyn PlatformKeyOperations>>,
    /// Its two on the client secret of an identity provider ([`ProviderSecretOperations`]), on every
    /// controller's handle.
    provider_secrets: Option<Arc<dyn ProviderSecretOperations>>,
    /// The controller program's backup, `Backup.Make` ([`BackupOperations`]), on the handle the
    /// API asks.
    backup: Option<Arc<dyn BackupOperations>>,
    /// `Server.Certificate` on a member without the CA ([`ServerCertificates`], #144 S2-6b), on
    /// a handle without [`Operations`].
    server_certificates: Option<Arc<dyn ServerCertificates>>,
    /// The fence of the scheduling caller's barriers and pinned writes, shared by the clones of
    /// the handle [`Seam::scheduling`] made; `None` on every other handle.
    fence: Option<Arc<fence::Table>>,
    /// Where [`Seam::read_set`] reads: behind a read index of the leader, on any replica
    /// ([`Seam::with_read_index`]). `None`: the store itself, which must lead.
    source: Option<Arc<dyn ReadIndexed>>,
    /// What the controller program answers the scheduling caller ([`SchedulingQuestions`]).
    questions: Option<Arc<dyn SchedulingQuestions>>,
    /// The uids given to the customers' caller, shared by this handle's clones.
    issued: Arc<issued::Issued>,
    /// What the quotas count, shared likewise.
    ledger: Arc<ledger::Ledger>,
    /// What the scheduling program says of its scheduler ([`SchedulerSays`]).
    scheduler: Option<SchedulerSays>,
    /// Tests: the next `Members.MakeController` held ([`Seam::with_held_make_controller`]).
    #[cfg(feature = "test-util")]
    held: Arc<std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
}

/// What a question of [`SchedulingQuestions`] answers, later.
pub type QuestionFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>>;

/// What the controller program answers the scheduling code (owner's decision Q459 a): one
/// question, answered yes or no. No key crosses it. Implemented in `torngat_controller`
/// (`volume_keys::VolumeKeyQuestions`), given to the scheduling caller's handle by
/// [`Seam::with_scheduling_questions`].
pub trait SchedulingQuestions: Send + Sync {
    /// Whether the key of the volume of uid `volume` was destroyed (a volume of that uid is then
    /// never placed again), read behind the leader's confirmation.
    fn volume_key_destroyed(&self, volume: Uuid) -> QuestionFuture<'_>;
}

/// The caller only, in both forms: never the store, the client or an operation.
impl std::fmt::Debug for Seam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seam")
            .field("caller", &self.caller)
            .finish_non_exhaustive()
    }
}

/// What [`Seam::local_get`] read: this replica's applied value, possibly stale (as
/// `torngat_store::LocalRead`, whose rules hold), in both forms.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalRead {
    pub(crate) value: Option<Versioned>,
    pub(crate) applied_index: Option<u64>,
}

impl LocalRead {
    /// The value, as of [`LocalRead::applied_index`]: possibly stale.
    pub fn into_stale_value(self) -> Option<Versioned> {
        self.value
    }

    /// The last entry applied when it read (`None` before the first).
    pub fn applied_index(&self) -> Option<u64> {
        self.applied_index
    }
}

impl From<torngat_store::LocalRead> for LocalRead {
    fn from(read: torngat_store::LocalRead) -> Self {
        let applied_index = read.applied_index();
        Self {
            value: read.into_stale_value(),
            applied_index,
        }
    }
}

/// Whether a value is present and how long it is, never the value: it may be secret.
impl std::fmt::Debug for LocalRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRead")
            .field("value_present", &self.value.is_some())
            .field("value_len", &self.value.as_ref().map(|v| v.value.len()))
            .field("applied_index", &self.applied_index)
            .finish()
    }
}

impl Seam {
    /// The serving program's handle on `store`, for the controller on node `node` (`None`: a
    /// handle that serves no node of its own, such as the controller's internal one or a test's).
    pub fn serving(store: Store, node: Option<Name>) -> Self {
        Self::here(Caller::Serving, store, node, None)
    }

    /// A handle of the first form for `caller`, given nothing beside the store.
    fn here(
        caller: Caller,
        store: Store,
        node: Option<Name>,
        fence: Option<Arc<fence::Table>>,
    ) -> Self {
        Self {
            caller,
            form: Form::Here(Arc::new(Here {
                store,
                node,
                operations: None,
                platform: None,
                provider_secrets: None,
                backup: None,
                server_certificates: None,
                fence,
                source: None,
                questions: None,
                issued: Arc::default(),
                ledger: Arc::default(),
                scheduler: None,
                #[cfg(feature = "test-util")]
                held: Arc::default(),
            })),
            spares: issued::Spares::default(),
        }
    }

    /// The customers' program's handle (#571) on what this one, of the first form, is on: under
    /// that caller's lists, with the operations it was given but the backup's and the volumes'
    /// keys', which no call of those lists asks. In the second form it is returned as it is, for its own
    /// caller, which [`server::Server::new`] refuses.
    pub fn for_customers(&self) -> Self {
        let mut seam = self.clone();
        if let Some(h) = seam.here_mut() {
            h.platform = None;
            h.backup = None;
            seam.caller = Caller::Tenant;
        }
        seam
    }

    /// The operators' program's handle (#571) on what this one, of the first form, is on: under that
    /// caller's lists, with the operations it was given but the volumes' keys', which no call of those
    /// lists asks. In the second form as [`Seam::for_customers`].
    pub fn for_operators(&self) -> Self {
        let mut seam = self.clone();
        if let Some(h) = seam.here_mut() {
            h.platform = None;
            seam.caller = Caller::Platform;
        }
        seam
    }

    /// The scheduling program's handle on `store` (#144 S2-4): its own lists, no local get, no
    /// operation that uses a key or signs, and three calls of its own, [`Seam::lead_token`],
    /// [`Seam::barrier`] and [`Seam::transact_in`], behind one fence ([`Fence`]). One fence per
    /// store per process: every scheduling handle made on `store` while another lives shares it,
    /// its clones and a handle made apart alike (#144 S2-4b).
    pub fn scheduling(store: Store) -> Self {
        let fence = fence::Table::of(&store);
        Self::here(Caller::Scheduling, store, None, Some(fence))
    }

    /// The second form: the handle of the `client`'s caller over the seam's `client` (the caller
    /// its socket serves, checked when it connected). It checks no list of keys and holds no
    /// operation of its own: the server's handle, the first form, does both.
    pub fn connected(client: client::Client) -> Self {
        Self {
            caller: client.caller(),
            form: Form::There(client),
            spares: issued::Spares::default(),
        }
    }

    /// The seam's client of the second form (its fault, read index source and records); `None`
    /// in the first.
    pub fn client(&self) -> Option<&client::Client> {
        match &self.form {
            Form::Here(_) => None,
            Form::There(c) => Some(c),
        }
    }

    /// The first form's own fields, to be given an operation; `None` in the second.
    fn here_mut(&mut self) -> Option<&mut Here> {
        match &mut self.form {
            Form::Here(h) => Some(Arc::make_mut(h)),
            Form::There(_) => None,
        }
    }

    /// This handle, with the controller program's operations that sign (`torngat_controller`'s,
    /// on a controller that holds the CA). Without them, each is refused
    /// ([`OpError::Unimplemented`]). In the second form the handle is returned unchanged: its
    /// operations are the server's handle's.
    pub fn with_operations(mut self, operations: Arc<dyn Operations>) -> Self {
        if let Some(h) = self.here_mut() {
            h.operations = Some(operations);
        }
        self
    }

    /// This handle, serving the controller on node `node` ([`Seam::node`]: the node the API and
    /// the operations refuse to remove or to make a renewal token for), with the operations it was
    /// given, shared with the handle it was made from: the controller program's serving socket
    /// serves its own handle so, with its node (#144 S2-6d). In the second form the handle is
    /// returned unchanged: its node is the server's.
    pub fn with_node(mut self, node: Name) -> Self {
        if let Some(h) = self.here_mut() {
            h.node = Some(node);
        }
        self
    }

    /// This handle, with the controller program's operation that uses the platform key
    /// (`torngat_controller`'s, given by `Controller::new`). Without it, `Volume.Key` is refused
    /// ([`OpError::Unimplemented`]). In the second form the handle is returned unchanged.
    pub fn with_platform_key_operations(
        mut self,
        platform: Arc<dyn PlatformKeyOperations>,
    ) -> Self {
        if let Some(h) = self.here_mut() {
            h.platform = Some(platform);
        }
        self
    }

    /// This handle, with the controller program's operations on the client secrets of identity
    /// providers (`torngat_controller`'s, given by `Controller::new`). Without them, both are refused
    /// ([`OpError::Unimplemented`]). In the second form the handle is returned unchanged.
    pub fn with_provider_secret_operations(
        mut self,
        secrets: Arc<dyn ProviderSecretOperations>,
    ) -> Self {
        if let Some(h) = self.here_mut() {
            h.provider_secrets = Some(secrets);
        }
        self
    }

    /// This handle, with the controller program's backup (`torngatd`'s). Without it,
    /// `Backup.Make` is refused ([`OpError::Unimplemented`]). In the second form the handle is
    /// returned unchanged.
    pub fn with_backup_operations(mut self, backup: Arc<dyn BackupOperations>) -> Self {
        if let Some(h) = self.here_mut() {
            h.backup = Some(backup);
        }
        self
    }

    /// This handle, with `Server.Certificate` of a member without the CA ([`FromLeader`], #144
    /// S2-6b): on a handle without the operations that sign ([`Seam::with_operations`]), which
    /// answer it themselves when they are given. In the second form the handle is returned
    /// unchanged.
    pub fn with_server_certificates(mut self, certificates: Arc<dyn ServerCertificates>) -> Self {
        if let Some(h) = self.here_mut() {
            h.server_certificates = Some(certificates);
        }
        self
    }

    /// This handle, with the controller program's answers to the scheduling code
    /// (`torngat_controller`'s). Without them, [`Seam::volume_key_destroyed`] is refused. In the
    /// second form the handle is returned unchanged.
    pub fn with_scheduling_questions(mut self, questions: Arc<dyn SchedulingQuestions>) -> Self {
        if let Some(h) = self.here_mut() {
            h.questions = Some(questions);
        }
        self
    }

    /// This handle, with what the controller program knows of its scheduling program's state (#571
    /// AS-3): taken in on the scheduling caller's socket, given out by [`Seam::scheduler_state`].
    /// In the second form the handle is returned unchanged.
    pub fn with_scheduler_says(mut self, says: SchedulerSays) -> Self {
        if let Some(h) = self.here_mut() {
            h.scheduler = Some(says);
        }
        self
    }

    /// What [`Seam::with_scheduler_says`] gave this handle; `None` without, and in the second form.
    pub(crate) fn scheduler_says(&self) -> Option<&SchedulerSays> {
        match &self.form {
            Form::Here(h) => h.scheduler.as_ref(),
            Form::There(_) => None,
        }
    }

    /// This handle, its [`Seam::read_set`] made by `source` (the peer transport's), so that it is
    /// answered on a replica that does not lead too: the seam's server gives its own. In the
    /// second form the handle is returned unchanged: the server's handle reads.
    pub fn with_read_index(mut self, source: Arc<dyn ReadIndexed>) -> Self {
        if let Some(h) = self.here_mut() {
            h.source = Some(source);
        }
        self
    }

    /// Tests: the next `Members.MakeController` of the first form runs later, once `go` has a
    /// permit, and answers at once that no answer came (`Unavailable`), as a call whose write is
    /// still on its way when its connection is lost. Never in a release build.
    #[cfg(feature = "test-util")]
    pub fn with_held_make_controller(mut self, go: Arc<tokio::sync::Semaphore>) -> Self {
        if let Some(h) = self.here_mut() {
            h.held = Arc::new(std::sync::Mutex::new(Some(go)));
        }
        self
    }

    /// Tests: each count of the quotas calls `before_page` with the organization's name before each page
    /// that it reads, on the thread that reads; in the second form unchanged.
    #[cfg(feature = "test-util")]
    pub fn with_held_counts(mut self, before_page: Arc<dyn Fn(&Name) + Send + Sync>) -> Self {
        if let Some(h) = self.here_mut() {
            h.ledger = Arc::new(ledger::Ledger::held(before_page));
        }
        self
    }

    /// Tests: this handle as `caller`'s, with what it was given; in the second form unchanged.
    #[cfg(feature = "test-util")]
    pub fn of_caller(mut self, caller: Caller) -> Self {
        if let Form::Here(_) = self.form {
            self.caller = caller;
        }
        self
    }

    /// Tests: the uids that this handle, the controller program's own, gave and that no write used.
    #[cfg(feature = "test-util")]
    pub fn uids_unspent(&self) -> usize {
        match &self.form {
            Form::Here(h) => h.issued.unspent(),
            Form::There(_) => 0,
        }
    }

    /// Tests: the uids that this handle was given and gives to its next creates.
    #[cfg(feature = "test-util")]
    pub fn uids_spare(&self) -> usize {
        self.spares.count()
    }

    /// The operations that sign, for the operation `call` of the caller's list, or the refusal
    /// `missing`: in the second form the client's, when `Describe` said the controller program has
    /// them.
    fn signing(&self, call: &str, missing: &str) -> Result<&dyn Operations, OpError> {
        self.may_operate(call)?;
        self.signer()
            .ok_or_else(|| OpError::Unimplemented(missing.into()))
    }

    fn signer(&self) -> Option<&dyn Operations> {
        match &self.form {
            Form::Here(h) => h.operations.as_deref(),
            Form::There(c) => c.signs().then_some(c as &dyn Operations),
        }
    }

    /// What [`Seam::renews_certificates`] says, asked for a description: a caller whose list does
    /// not hold the call is no refusal, so nothing is logged.
    pub(crate) fn signs(&self) -> bool {
        server::may_call(self.caller, server::OPERATIONS, RENEWAL) && self.signer().is_some()
    }

    /// Whether this handle has `Node.RenewCertificate`: `Ok`, or its refusal. For a caller that
    /// refuses before it counts an attempt.
    pub fn renews_certificates(&self) -> Result<(), OpError> {
        self.signing(RENEWAL, operations::NO_RENEWAL).map(drop)
    }

    /// Whether this handle has `Member.FirstCertificates`: `Ok`, or its refusal.
    pub fn issues_member_certificates(&self) -> Result<(), OpError> {
        self.signing(
            "MemberFirstCertificates",
            operations::NO_MEMBER_CERTIFICATES,
        )
        .map(drop)
    }

    /// The node of the controller this handle serves: the API refuses to remove it or to make a
    /// renewal token for it, and so do the operations.
    pub fn node(&self) -> Option<&Name> {
        match &self.form {
            Form::Here(h) => h.node.as_ref(),
            Form::There(c) => c.node(),
        }
    }

    /// The fence's table of a scheduling handle (tests).
    #[cfg(test)]
    pub(crate) fn fence_table(&self) -> Option<&fence::Table> {
        match &self.form {
            Form::Here(h) => h.fence.as_deref(),
            Form::There(_) => None,
        }
    }

    pub fn caller(&self) -> Caller {
        self.caller
    }

    /// `Ok` when `allowed`, else the refusal of `what` on `path`, logged.
    fn check(&self, allowed: bool, what: &str, path: &str) -> Result<(), StoreError> {
        if allowed {
            return Ok(());
        }
        Err(self.refusal(what, path))
    }

    /// The refusal of `what` on `path`, logged.
    fn refusal(&self, what: &str, path: &str) -> StoreError {
        tracing::error!(caller = ?self.caller, what, key = path,
            "a call outside the caller's list was refused");
        StoreError::Refused(format!("{:?} may not {what} {path}", self.caller))
    }

    fn may_read_key(&self, key: &Key) -> Result<(), StoreError> {
        let k = key.as_str();
        self.check(self.caller.reads().holds_key(k), "read", k)
    }

    fn may_read_prefix(&self, prefix: &Prefix) -> Result<(), StoreError> {
        let p = prefix.as_str();
        self.check(self.caller.reads().holds_prefix(p), "read the prefix", p)
    }

    /// A put of `key` by itself: on the write list, and not one that is only put again
    /// ([`organization_state`]).
    fn may_write(&self, key: &Key) -> Result<(), StoreError> {
        self.is_on_the_write_list(key)?;
        self.may_change(key, "write")
    }

    fn is_on_the_write_list(&self, key: &Key) -> Result<(), StoreError> {
        let k = key.as_str();
        self.check(self.caller.writes().holds_key(k), "write", k)
    }

    fn may_change(&self, key: &Key, what: &str) -> Result<(), StoreError> {
        let only_again = organization_state::only_again(self.caller, key);
        self.check(only_again.is_none(), what, key.as_str())
    }

    fn may_delete(&self, key: &Key) -> Result<(), StoreError> {
        let k = key.as_str();
        let may = self.caller.writes().holds_key(k) || self.caller.deletes_only().holds_key(k);
        self.check(may, "delete", k)?;
        self.may_change(key, "delete")
    }

    /// Each condition of `txn` on the read list, each put on the write list, each delete on that
    /// or on the list of deletes.
    fn may_transact(&self, txn: &Transaction) -> Result<(), StoreError> {
        for c in &txn.conditions {
            self.may_read_key(c.key())?;
        }
        for o in &txn.operations {
            match o {
                Operation::Put { key, .. } => self.is_on_the_write_list(key)?,
                Operation::Delete { key } => self.may_delete(key)?,
            }
        }
        Ok(())
    }

    /// `Ok` when the caller's list of calls, the one its socket serves
    /// ([`server::SERVING_CALLS`] and the others), holds the call `name` of
    /// `service`; its refusal otherwise, logged. In both forms, before anything is sent: every
    /// call that is not on every caller's list checks it (each named operation, the local get, the
    /// read behind the leader, the scheduling caller's four), so for them one list rules both
    /// forms, and across the socket the server's gate checks it again; the shared calls of `Store`
    /// are on every list and check their keys instead.
    fn may_call(&self, service: &str, name: &str) -> Result<(), StoreError> {
        if server::may_call(self.caller, service, name) {
            return Ok(());
        }
        Err(self.refusal("call", &format!("{service}{name}")))
    }

    /// [`Seam::may_call`] for the operation `name` (`Operations` service), as an operation's
    /// refusal.
    fn may_operate(&self, name: &str) -> Result<(), OpError> {
        self.may_call(server::OPERATIONS, name)
            .map_err(OpError::Store)
    }

    /// `Ok` when `proof` leaves room in one write for the operation's own condition
    /// ([`MOST_PROOF`]), and each of its keys is on the caller's read list, as those of its
    /// transactions are: an operation's answer tells whether they are as the caller says.
    fn may_rest_on(&self, proof: &Proof) -> Result<(), OpError> {
        let count = proof.conditions().len();
        if count > MOST_PROOF {
            return Err(OpError::Internal(format!(
                "a proof of {count} conditions: an operation takes {MOST_PROOF} at most"
            )));
        }
        let mut keys = proof.conditions().iter().map(Condition::key);
        keys.try_for_each(|key| self.may_read_key(key))
            .map_err(OpError::Store)
    }

    /// `Get`: as [`Store::get`]; an image of the platform is cut for the customers' caller
    /// ([`platform_images`]), here and in [`Seam::list`].
    pub async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        match &self.form {
            Form::Here(h) => {
                if platform_images::cut(self.caller, key.as_str()) {
                    let v = h.store.get(key).await?;
                    return Ok(v.map(|v| platform_images::shown(key, v)));
                }
                self.may_read_key(key)?;
                h.store.get(key).await
            }
            Form::There(c) => c.get(key).await,
        }
    }

    /// `List`: as [`Store::list`].
    pub async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        match &self.form {
            Form::Here(h) => {
                if platform_images::cut(self.caller, prefix.as_str()) {
                    let rows = h.store.list(prefix, start_after, limit).await?;
                    return Ok(platform_images::all_shown(rows));
                }
                self.may_read_prefix(prefix)?;
                h.store.list(prefix, start_after, limit).await
            }
            Form::There(c) => c.list(prefix, start_after, limit).await,
        }
    }

    /// `List` with `max_bytes`: as [`Store::list_within`].
    pub async fn list_within(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Listed, StoreError> {
        match &self.form {
            Form::Here(h) => {
                if platform_images::cut(self.caller, prefix.as_str()) {
                    let (store, after) = (&h.store, start_after);
                    return platform_images::list_within(store, prefix, after, limit, max_bytes)
                        .await;
                }
                self.may_read_prefix(prefix)?;
                h.store
                    .list_within(prefix, start_after, limit, max_bytes)
                    .await
            }
            Form::There(c) => c.list_within(prefix, start_after, limit, max_bytes).await,
        }
    }

    /// `ReadPrefixes`: as [`Store::read_prefixes`], every prefix checked before any is read.
    pub async fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> Result<(Rows, Option<u64>), StoreError> {
        match &self.form {
            Form::Here(h) => {
                for p in prefixes {
                    self.may_read_prefix(p)?;
                }
                h.store.read_prefixes(prefixes).await
            }
            Form::There(c) => Kv::read_prefixes(c, prefixes).await,
        }
    }

    /// `Watch`: as [`Store::watch_any`], every prefix checked first. Asynchronous: in the second
    /// form it returns once the server subscribed, so that a read after it misses no change.
    pub async fn watch_any(&self, prefixes: Vec<Prefix>) -> Result<Watch, StoreError> {
        match &self.form {
            Form::Here(h) => {
                for p in &prefixes {
                    self.may_read_prefix(p)?;
                }
                Ok(h.store.watch_any(prefixes).into())
            }
            Form::There(c) => c.watch_any(prefixes).await.map(Watch::from),
        }
    }

    /// `LocalGet`: as [`Store::local_get`] (not linearizable), for the keys of
    /// [`Caller::local_gets`] only. In the first form the blocking point read of this replica's
    /// database is made off the async threads (a task that fails is [`StoreError::Io`]).
    pub async fn local_get(&self, key: &Key) -> Result<LocalRead, StoreError> {
        self.may_call(server::STORE, "LocalGet")?;
        match &self.form {
            Form::Here(h) => {
                let k = key.as_str();
                self.check(
                    self.caller.local_gets().contains(&k),
                    "read from its copy",
                    k,
                )?;
                from_its_copy(&h.store, key).await.map(LocalRead::from)
            }
            Form::There(c) => c.local_get(key).await,
        }
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader`].
    pub async fn confirm_leader(&self) -> Result<(), StoreError> {
        match &self.form {
            Form::Here(h) => h.store.confirm_leader().await,
            Form::There(c) => Kv::confirm_leader(c).await,
        }
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader_index`], the read index of the confirmation.
    pub async fn confirm_leader_index(&self) -> Result<u64, StoreError> {
        match &self.form {
            Form::Here(h) => h.store.confirm_leader_index().await,
            Form::There(c) => c.confirm_leader_index().await,
        }
    }

    /// `ReadBehindLeader`: `source`'s read behind a read index of the leader
    /// ([`ReadIndexed::read_prefixes`]), every prefix checked against the read list first, as
    /// [`Seam::read_prefixes`] does. A refusal is the store's ([`StoreError::Refused`]), boxed.
    /// Across the seam's socket it crosses as `unavailable`, as every failure of that call
    /// (`seam.proto`); the reason stays in the server's log. In the second form nothing is checked
    /// here: `source` is the client, whose server checks. That holds only if `source` is that
    /// client: when S2-6 runs the serving program, the source it is given must be its client,
    /// never a reader of its own.
    pub async fn read_behind_leader(
        &self,
        source: &dyn ReadIndexed,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Result<Read, ReadIndexError> {
        self.may_call(server::STORE, "ReadBehindLeader")?;
        if let Form::Here(_) = self.form {
            for p in &prefixes {
                self.may_read_prefix(p)?;
            }
        }
        source.read_prefixes(prefixes, deadline).await
    }

    /// `ReadSet`, not the scheduling caller's (#556 R3-5b): as [`Store::read_set`], the keys and
    /// the rows of `set` from one view, whole or refused ([`StoreError::SetTooLarge`]), by
    /// `deadline` ([`StoreError::Unavailable`] past it). Every key and every prefix is checked
    /// against the caller's read list before anything is asked: one off it refuses the call. With a read
    /// index source ([`Seam::with_read_index`]; always so across the socket) it is behind a read
    /// index of the leader asked after the call, on any replica, and its failures but the bound's
    /// are `Unavailable`, why in this program's log; without one it is the store's own, which
    /// must lead.
    pub async fn read_set(
        &self,
        set: ReadSet,
        deadline: tokio::time::Instant,
    ) -> Result<SetRead, StoreError> {
        self.may_call(server::STORE, "ReadSet")?;
        if let Form::Here(_) = self.form {
            for k in set.keys() {
                self.may_read_key(k)?;
            }
            for p in set.prefixes() {
                self.may_read_prefix(p)?;
            }
        }
        let read = async {
            match &self.form {
                Form::Here(h) => match &h.source {
                    None => h.store.read_set(&set).await,
                    Some(source) => source.read_set(set, deadline).await.map_err(set_failure),
                },
                Form::There(c) => c.read_set(set, deadline).await,
            }
        };
        tokio::time::timeout_at(deadline, read)
            .await
            .unwrap_or_else(|_| {
                tracing::info!("a read of a set did not end by its deadline");
                Err(StoreError::Unavailable)
            })
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader_index_within`].
    pub async fn confirm_leader_index_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<u64, Unconfirmed> {
        match &self.form {
            Form::Here(h) => h.store.confirm_leader_index_within(quorum, apply).await,
            Form::There(c) => c.confirm_leader_index_within(quorum, apply).await,
        }
    }

    /// `View`: Raft's view of this replica ([`View`]).
    pub fn view(&self) -> View {
        View(match &self.form {
            Form::Here(h) => ViewForm::Here(h.store.clone()),
            Form::There(c) => ViewForm::There(c.clone()),
        })
    }

    /// `Put`: as [`Store::put`], for a key of the write list.
    pub async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        match &self.form {
            Form::Here(h) => {
                self.may_write(&key)?;
                let written = Written::alone(&key, Some(&value), &precondition);
                let adds = self.adds(h, &written).await?;
                let spent = self.may_write_records(h, written).await?;
                let answer = match adds {
                    None => h.store.put(key, value, precondition).await,
                    Some(adds) => put_in_a_place(h, adds, key, value, precondition).await,
                };
                h.issued.settle(spent, &answer);
                answer
            }
            Form::There(c) => c.put(key, value, precondition).await,
        }
    }

    /// `Delete`: as [`Store::delete`], for a key of the write list or of the deletes'
    /// ([`Caller::deletes_only`]).
    pub async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        match &self.form {
            Form::Here(h) => {
                self.may_delete(&key)?;
                let written = Written::alone(&key, None, &precondition);
                self.may_write_records(h, written).await?;
                h.store.delete(key, precondition).await
            }
            Form::There(c) => c.delete(key, precondition).await,
        }
    }

    /// `Transact`: as [`Store::transact`]. Each condition's key must be on the read list and each
    /// operation's on the write list (a delete's: that or the deletes'); one that is not refuses the
    /// whole of it, before it is sent. The customers' caller puts an organization's state key again
    /// as it is, on its revision, and nothing else; the operators' a project's
    /// ([`organization_state`]). What the customers' writes of customers' resources, here and in
    /// [`Seam::put`] and [`Seam::delete`], is under a rule of its own ([`customers_write`]).
    pub async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        match &self.form {
            Form::Here(h) => {
                self.may_transact(&txn)?;
                self.may_put_again(&h.store, &txn).await?;
                let written = Written::all_of(&txn);
                let adds = self.adds(h, &written).await?;
                let spent = self.may_write_records(h, written).await?;
                let answer = match adds {
                    None => h.store.transact(txn).await,
                    Some(adds) => send_in_a_place(h, adds, txn).await,
                };
                h.issued.settle(spent, &answer);
                answer
            }
            Form::There(c) => c.transact(txn).await,
        }
    }

    /// What `writes` add to what a customer holds, if this caller's writes are checked against quotas.
    async fn adds(&self, h: &Here, writes: &[Written<'_>]) -> Result<Option<Adds>, StoreError> {
        if !self.caller.writes_for_customers() {
            return Ok(None);
        }
        customers_write::adds(&h.store, writes).await
    }

    /// The fence of a handle of the first form: its scheduling handle's ([`Seam::scheduling`]), or
    /// the refusal to `what` (logged) for one made without a fence.
    fn fence_of<'a>(&self, h: &'a Here, what: &str) -> Result<&'a fence::Table, StoreError> {
        h.fence
            .as_deref()
            .ok_or_else(|| self.refusal(what, "behind a fence"))
    }

    /// `LeadToken`, the scheduling caller's alone: as [`Store::lead_token`], the lead this replica
    /// holds now. Take it right after a confirmation; pin writes to it ([`Seam::transact_in`]).
    /// In the second form its two parts cross ([`LeadToken::parts`]).
    pub async fn lead_token(&self) -> Result<LeadToken, StoreError> {
        self.may_call(server::STORE, "LeadToken")?;
        match &self.form {
            Form::Here(h) => h.store.lead_token(),
            Form::There(c) => c.lead_token().await,
        }
    }

    /// `Barrier`, the scheduling caller's alone: [`Store::barrier`] behind the fence (Q402 a).
    /// A run replaced by a later one, or an older view of the current run, is refused; otherwise
    /// `fence` becomes the current pair, every pinned write of another pair is refused from then
    /// on, and the barrier waits until those let in before have ended before it asks the store's.
    /// The pair's own pinned writes are let in only once the store's barrier answered. Refused
    /// when a later barrier, of any pair, was asked meanwhile: while it waited (nothing sent) or
    /// once the store answered (the store's barrier was sent). Answers within one write timeout of
    /// the store in all, the wait and the store's barrier together ([`StoreError::Unavailable`]
    /// past it; nothing sent when the wait was the longer). In the second form the server's
    /// handle does all this; a lost answer is an unknown outcome, never sent again.
    pub async fn barrier(&self, fence: Fence) -> Result<u64, StoreError> {
        self.may_call(server::STORE, "Barrier")?;
        let h = match &self.form {
            Form::Here(h) => h,
            Form::There(c) => return c.barrier(fence).await,
        };
        let table = self.fence_of(h, "ask a barrier")?;
        let deadline = tokio::time::Instant::now() + h.store.write_timeout();
        let number = table.before_barrier(fence, deadline).await?;
        let index = tokio::time::timeout_at(deadline, h.store.barrier())
            .await
            .map_err(|_| StoreError::Unavailable)??;
        table.taken(fence, number)?;
        Ok(index)
    }

    /// `TransactIn`, the scheduling caller's alone: [`Store::transact_in`], its conditions and
    /// operations checked against the lists as [`Seam::transact`]'s, then the fence: refused
    /// unless `fence` is the pair of the last barrier taken, before anything is sent. A write let
    /// in is counted until the store's call returns; a barrier waits for it. In the second form
    /// the server's handle checks all this; a lost answer is an unknown outcome, never sent again.
    pub async fn transact_in(
        &self,
        lead: &LeadToken,
        fence: Fence,
        txn: Transaction,
    ) -> Result<u64, StoreError> {
        self.may_call(server::STORE, "TransactIn")?;
        let h = match &self.form {
            Form::Here(h) => h,
            Form::There(c) => return c.transact_in(lead, fence, txn).await,
        };
        let table = self.fence_of(h, "write pinned to a lead")?;
        // The rules on what a caller of the API writes ([`organization_state`], [`customers_write`])
        // are not run here: this call never goes on the list of either without them.
        self.may_transact(&txn)?;
        let _admitted = table.admit(fence)?;
        h.store.transact_in(lead, txn).await
    }

    /// `VolumeKeyDestroyed`, the scheduling caller's alone (owner's decision Q459 a): whether the
    /// key of the volume of uid `volume` was destroyed, the controller program's answer
    /// ([`SchedulingQuestions`]); refused without it. In the second form, the server's handle's.
    pub async fn volume_key_destroyed(&self, volume: Uuid) -> Result<bool, StoreError> {
        self.may_call(server::STORE, "VolumeKeyDestroyed")?;
        match &self.form {
            Form::Here(h) => match &h.questions {
                Some(q) => q.volume_key_destroyed(volume).await,
                None => Err(StoreError::Refused(
                    "this handle is given no answer to whether a volume's key was destroyed".into(),
                )),
            },
            Form::There(c) => c.volume_key_destroyed(volume).await,
        }
    }

    /// `Members.Create` ([`operations::create_member`]): the new record's id.
    pub async fn member_create(
        &self,
        node: &Name,
        kind: MemberKind,
        proof: Proof,
    ) -> Result<NodeId, OpError> {
        self.may_operate("MembersCreate")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                let now = OffsetDateTime::now_utc();
                operations::create_member(&h.store, node, kind, now, &proof).await
            }
            Form::There(c) => c.member_create(node, kind, proof).await,
        }
    }

    /// `Members.MarkRemoving` ([`operations::mark_member_removing`]): the record as written.
    pub async fn member_mark_removing(
        &self,
        id: NodeId,
        kind: MemberKind,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.may_operate("MembersMarkRemoving")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                let now = OffsetDateTime::now_utc();
                operations::mark_member_removing(&h.store, id, kind, now, &proof).await
            }
            Form::There(c) => c.member_mark_removing(id, kind, proof).await,
        }
    }

    /// `Members.Renew` ([`operations::renew_member`]): the record's id and the record as written.
    pub async fn member_renew(
        &self,
        node: &Name,
        proof: Proof,
    ) -> Result<(NodeId, Record), OpError> {
        self.may_operate("MembersRenew")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                operations::renew_member(&h.store, node, OffsetDateTime::now_utc(), &proof).await
            }
            Form::There(c) => c.member_renew(node, proof).await,
        }
    }

    /// `Members.SetAddress` ([`operations::set_member_address`]): the record as written.
    pub async fn member_set_address(
        &self,
        id: NodeId,
        address: SocketAddr,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.may_operate("MembersSetAddress")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                operations::set_member_address(&h.store, id, address, &proof).await
            }
            Form::There(c) => c.member_set_address(id, address, proof).await,
        }
    }

    /// `Members.MakeController` ([`operations::make_member_controller`]): the record as written.
    pub async fn member_make_controller(
        &self,
        id: NodeId,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.may_operate("MembersMakeController")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                #[cfg(feature = "test-util")]
                if let Some(go) = h.held.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    let store = h.store.clone();
                    tokio::spawn(async move {
                        drop(go.acquire().await);
                        let now = OffsetDateTime::now_utc();
                        let _ = operations::make_member_controller(&store, id, now, &proof).await;
                    });
                    return Err(OpError::Store(StoreError::Unavailable));
                }
                let now = OffsetDateTime::now_utc();
                operations::make_member_controller(&h.store, id, now, &proof).await
            }
            Form::There(c) => c.member_make_controller(id, proof).await,
        }
    }

    /// `Members.EndWait` ([`operations::end_member_wait`]): the record and the mark as stored.
    pub async fn member_end_wait(
        &self,
        node: &Name,
        id: NodeId,
        ending: EndWait,
        proof: Proof,
    ) -> Result<(Record, Mark), OpError> {
        self.may_operate("MembersEndWait")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                let now = OffsetDateTime::now_utc();
                operations::end_member_wait(&h.store, node, id, ending, now, &proof).await
            }
            Form::There(c) => c.member_end_wait(node, id, ending, proof).await,
        }
    }

    /// `AdminKeys.Replace` ([`operations::replace_admin_keys`]).
    pub async fn replace_admin_keys(&self, keys: &AdminKeys, revision: u64) -> Result<(), OpError> {
        self.may_operate("AdminKeysReplace")?;
        match &self.form {
            Form::Here(h) => operations::replace_admin_keys(&h.store, keys, revision).await,
            Form::There(c) => c.replace_admin_keys(keys, revision).await,
        }
    }

    /// `Level.Hold` ([`operations::set_level_hold`]): what is stored after.
    pub async fn set_level_hold(&self, hold: bool, proof: Proof) -> Result<LevelStored, OpError> {
        self.may_operate("LevelHold")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                operations::set_level_hold(&h.store, hold, &proof).await
            }
            Form::There(c) => c.set_level_hold(hold, proof).await,
        }
    }

    /// `Scheduler.State` (#571 AS-3): the scheduler's state on this handle's controller, from the
    /// controller program's memory, for `status.scheduler` alone. `None`: it does not take itself
    /// for the leader, its scheduling program said nothing yet, or none has been there for less than
    /// 5 s of this lead.
    pub async fn scheduler_state(
        &self,
    ) -> Result<Option<torngat_api::node::SchedulerStatus>, OpError> {
        self.may_operate("SchedulerState")?;
        match &self.form {
            Form::Here(h) => {
                let says = h.scheduler.as_ref().ok_or_else(|| {
                    OpError::Unimplemented("the scheduler's state is not known here".into())
                })?;
                Ok(says.shown().filter(|_| h.store.believes_leader()))
            }
            Form::There(c) => c.scheduler_state().await,
        }
    }

    /// `Quota.Use` (#145): what `scope`, an organization or a project, holds, as a quota counts it, and the
    /// limits of the organization, as of now, on the leader alone. [`StoreError::Unavailable`] while the
    /// organization's records are being read and that takes longer than `ask` waits; asked again, it is
    /// answered once they were. The customers' caller asks [`QuotaAsk::AtOnce`] alone, a few at a time.
    pub async fn quota_use(&self, scope: &Scope, ask: QuotaAsk) -> Result<Quota, OpError> {
        self.may_operate("QuotaUse")?;
        match &self.form {
            Form::Here(h) => {
                let of = match scope.clone() {
                    Scope::Platform => {
                        return Err(OpError::Invalid("the platform has no quota".into()));
                    }
                    Scope::Organization { org } => ledger::Of { org, project: None },
                    Scope::Project { org, project } => ledger::Of {
                        org,
                        project: Some(project),
                    },
                };
                Ok(match (self.caller, ask) {
                    (Caller::Tenant, QuotaAsk::AtOnce) => {
                        h.ledger.customers_quota(&h.store, of).await?
                    }
                    (Caller::Tenant, _) => {
                        return Err(self.refusal("wait for", "the count of a quota").into());
                    }
                    _ => h.ledger.quota(&h.store, of, ask).await?,
                })
            }
            Form::There(c) => c.quota_use(scope, ask).await,
        }
    }

    /// `Volume.DestroyKey` ([`operations::destroy_volume_key`]).
    pub async fn destroy_volume_key(
        &self,
        scope: &Scope,
        name: &Name,
        uid: Uuid,
    ) -> Result<(), OpError> {
        self.may_operate("VolumeDestroyKey")?;
        match &self.form {
            Form::Here(h) => operations::destroy_volume_key(&h.store, scope, name, uid).await,
            Form::There(c) => c.destroy_volume_key(scope, name, uid).await,
        }
    }

    /// `Project.End` ([`operations::end_project`]), of a project whose record the caller may write:
    /// the platform's own organization's are the operators' API's to end, the others the customers'
    /// (#553). Across the socket one at a time: a second asked meanwhile is [`OpError::Conflict`].
    pub async fn end_project(&self, scope: &Scope, uid: Uuid, marked: u64) -> Result<(), OpError> {
        self.may_operate("ProjectEnd")?;
        match &self.form {
            Form::Here(h) => {
                if matches!(scope, Scope::Project { .. }) {
                    self.may_write(&Key::new("tenancy", scope.segments())?)?;
                }
                let now = OffsetDateTime::now_utc();
                operations::end_project(&h.store, scope, uid, marked, now).await
            }
            Form::There(c) => c.end_project(scope, uid, marked).await,
        }
    }

    /// A uid for an object about to be made. For the customers' caller one that the controller
    /// program issued ([`issued`]), as its creates are refused with any other
    /// ([`StoreError::UidNotIssued`]): one this handle still has, or a new one. For the others a new
    /// one of their own.
    pub async fn new_uid(&self) -> Result<NewUid, StoreError> {
        match self.spares.take() {
            Some(uid) => Ok(uid),
            None => self.fresh_uid().await,
        }
    }

    /// [`Seam::new_uid`], never one that was given before: after a create that was refused its uid.
    pub async fn fresh_uid(&self) -> Result<NewUid, StoreError> {
        let uid = self.issue_uid().await?;
        let uid = self.spares.new_uid(uid, tokio::time::Instant::now());
        if self.caller != Caller::Tenant {
            // Never given out again: its create may have been made though its answer was lost, and
            // nothing would refuse a second object with it.
            uid.used();
        }
        Ok(uid)
    }

    /// `Uid.New`.
    pub(crate) async fn issue_uid(&self) -> Result<Uuid, StoreError> {
        if self.caller != Caller::Tenant {
            return Ok(Uuid::now_v7());
        }
        self.may_call(server::OPERATIONS, "UidNew")?;
        match &self.form {
            Form::Here(h) => h.issued.issue(&h.store).await,
            Form::There(c) => c.new_uid().await,
        }
    }

    /// `Node.RenewalToken` ([`operations::set_renewal_token`]): whether it replaced one.
    pub async fn renewal_token(
        &self,
        node: &Name,
        record: torngat_pki::RenewalTokenRecord,
        proof: Proof,
    ) -> Result<bool, OpError> {
        self.may_operate("NodeRenewalToken")?;
        match &self.form {
            Form::Here(h) => {
                self.may_rest_on(&proof)?;
                let own = h.node.as_ref();
                operations::set_renewal_token(&h.store, own, node, record, &proof).await
            }
            Form::There(c) => c.renewal_token(node, record, proof).await,
        }
    }

    /// `Node.Remove` ([`operations::remove_node`]).
    pub async fn remove_node(&self, node: &Name) -> Result<(), OpError> {
        self.may_operate("NodeRemove")?;
        match &self.form {
            Form::Here(h) => operations::remove_node(&h.store, h.node.as_ref(), node).await,
            Form::There(c) => c.remove_node(node).await,
        }
    }

    /// `Node.RenewCertificate` ([`Operations::renew_certificate`]).
    pub async fn renew_certificate(
        &self,
        node: Name,
        caller: Uuid,
        csr_der: Vec<u8>,
    ) -> Result<Certificate, OpError> {
        self.signing(RENEWAL, operations::NO_RENEWAL)?
            .renew_certificate(node, caller, csr_der)
            .await
    }

    /// `Member.FirstCertificates` ([`Operations::first_certificates`]).
    pub async fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> Result<FirstCertificates, OpError> {
        self.signing(
            "MemberFirstCertificates",
            operations::NO_MEMBER_CERTIFICATES,
        )?
        .first_certificates(node, cert_der, peer_csr_der, controller_csr_der)
        .await
    }

    /// `Volume.Key` ([`PlatformKeyOperations::volume_key`]): the key or the refusal, with the
    /// store writes proposed for the call (0 and [`OpError::Unimplemented`] without the
    /// operation). In the second form, always the client's: the server's handle refuses.
    pub async fn volume_key(
        &self,
        node: Name,
        caller: Uuid,
        scope: Scope,
        name: Name,
        uid: Uuid,
    ) -> VolumeKeyAnswer {
        if let Err(e) = self.may_operate("VolumeKey") {
            return VolumeKeyAnswer {
                writes: 0,
                key: Err(e),
            };
        }
        let platform: Option<&dyn PlatformKeyOperations> = match &self.form {
            Form::Here(h) => h.platform.as_deref(),
            Form::There(c) => Some(c),
        };
        match platform {
            Some(p) => p.volume_key(node, caller, scope, name, uid).await,
            None => VolumeKeyAnswer {
                writes: 0,
                key: Err(OpError::Unimplemented(operations::NO_VOLUME_KEYS.into())),
            },
        }
    }

    /// `Provider.SealSecret` ([`ProviderSecretOperations::seal_provider_secret`]).
    pub async fn seal_provider_secret(
        &self,
        at: &ProviderAt,
        secret: &Arc<torngat_keys::Text>,
        by: &str,
        proof: Proof,
    ) -> Result<(), OpError> {
        let secrets = self.provider_secrets("ProviderSealSecret")?;
        if let Form::Here(_) = self.form {
            self.may_rest_on(&proof)?;
        }
        let (at, secret, by) = (at.clone(), secret.clone(), by.to_owned());
        secrets.seal_provider_secret(at, secret, by, proof).await
    }

    /// `Provider.OpenSecret` ([`ProviderSecretOperations::open_provider_secret`]).
    pub async fn open_provider_secret(
        &self,
        at: ProviderAt,
    ) -> Result<torngat_keys::Text, OpError> {
        let secrets = self.provider_secrets("ProviderOpenSecret")?;
        secrets.open_provider_secret(at).await
    }

    /// The operations on providers' secrets, for the one called `call` on the caller's list.
    fn provider_secrets(&self, call: &str) -> Result<&dyn ProviderSecretOperations, OpError> {
        self.may_operate(call)?;
        let secrets: Option<&dyn ProviderSecretOperations> = match &self.form {
            Form::Here(h) => h.provider_secrets.as_deref(),
            Form::There(c) => Some(c),
        };
        secrets.ok_or_else(|| OpError::Unimplemented(operations::NO_PROVIDER_SECRETS.into()))
    }

    /// `Backup.Make` ([`BackupOperations::make_backup`]): the backup sealed for the recovery code,
    /// `None` without one. In the second form, always the client's: the server's handle refuses.
    pub async fn make_backup(&self) -> Result<Option<SealedBackup>, OpError> {
        self.may_operate("BackupMake")?;
        let backup: Option<&dyn BackupOperations> = match &self.form {
            Form::Here(h) => h.backup.as_deref(),
            Form::There(c) => Some(c),
        };
        match backup {
            Some(b) => b.make_backup().await,
            None => Err(OpError::Unimplemented(operations::NO_BACKUPS.into())),
        }
    }

    /// `Join.FileKey` ([`Operations::join_file_key`]).
    pub async fn join_file_key(&self, join: FileKeyJoin) -> Result<Certificate, OpError> {
        self.signing("JoinFileKey", operations::NO_JOIN)?
            .join_file_key(join)
            .await
    }

    /// `Join.Begin` ([`Operations::join_begin`]).
    pub async fn join_begin(&self, join: TpmJoin) -> Result<Challenge, OpError> {
        self.signing("JoinBegin", operations::NO_JOIN)?
            .join_begin(join)
            .await
    }

    /// `Join.Finish` ([`Operations::join_finish`]).
    pub async fn join_finish(&self, answer: TpmAnswer) -> Result<Certificate, OpError> {
        self.signing("JoinFinish", operations::NO_JOIN)?
            .join_finish(answer)
            .await
    }

    /// `Join.Resume` ([`Operations::join_resume`]).
    pub async fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<Certificate, OpError> {
        self.signing("JoinResume", operations::NO_JOIN)?
            .join_resume(node, csr_der, peer)
            .await
    }

    /// `Join.RenewWithToken` ([`Operations::join_renew_with_token`]).
    pub async fn join_renew_with_token(
        &self,
        token: Secret,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<Certificate, OpError> {
        self.signing("JoinRenewWithToken", operations::NO_JOIN)?
            .join_renew_with_token(token, csr_der, peer)
            .await
    }

    /// `Server.Certificate` ([`Operations::server_certificate`]), for a role of the caller's
    /// ([`Caller::server_roles`]), another being refused in both forms before anything is asked; on
    /// a member without the CA, [`ServerCertificates::server_certificate`] (#144 S2-6b). In the
    /// second form it is always asked of the server, whose handle answers it by either or refuses
    /// it, as `Describe`'s `signs` does not say whether a member's form is there.
    pub async fn server_certificate(
        &self,
        role: ServerRole,
        csr_der: Vec<u8>,
    ) -> Result<Certificate, OpError> {
        self.may_operate("ServerCertificate")?;
        let own = self.caller.server_roles().contains(&role);
        self.check(own, "ask the certificate of", role.dns_name())
            .map_err(OpError::Store)?;
        let certificates: Option<&dyn ServerCertificates> = match &self.form {
            Form::Here(h) => match (&h.operations, &h.server_certificates) {
                (Some(o), _) => {
                    return o.server_certificate(role, csr_der).await;
                }
                (None, m) => m.as_deref(),
            },
            Form::There(c) => {
                return Operations::server_certificate(c, role, csr_der).await;
            }
        };
        let Some(certificates) = certificates else {
            return Err(OpError::Unimplemented(
                operations::NO_SERVER_CERTIFICATES.into(),
            ));
        };
        certificates.server_certificate(role, csr_der).await
    }
}

/// Sends `txn`, which adds `adds` to what a customer holds, once the quota lets it. One that the quota
/// refuses is answered as the store would when a condition of it does not hold: a create sent again is
/// told that it was made, and one of a name that is taken that it is.
async fn send_in_a_place(h: &Here, adds: Adds, txn: Transaction) -> Result<u64, StoreError> {
    let refused = match h.ledger.admit(&h.store, adds).await {
        Ok(place) => return place.send(&h.store, txn).await,
        Err(e) => e,
    };
    if let StoreError::QuotaExceeded(_)
    | StoreError::QuotaUnreadable { .. }
    | StoreError::QuotaBusy = refused
    {
        // After it this replica's copy holds all that landed before.
        h.store.confirm_leader().await?;
        let mut failed = Vec::new();
        for (position, condition) in txn.conditions.iter().enumerate() {
            let now = from_its_copy(&h.store, condition.key()).await?;
            let current = now.into_stale_value().map(|v| v.revision);
            if !condition.holds(current) {
                failed.push(FailedCondition { position, current });
            }
        }
        if !failed.is_empty() {
            return Err(StoreError::ConditionFailed { failed });
        }
    }
    Err(refused)
}

/// [`send_in_a_place`] of one put, answered as [`Store::put`] does.
async fn put_in_a_place(
    h: &Here,
    adds: Adds,
    key: Key,
    value: Vec<u8>,
    precondition: Precondition,
) -> Result<u64, StoreError> {
    let condition = match precondition {
        Precondition::None => None,
        Precondition::Absent => Some(Condition::Absent { key: key.clone() }),
        Precondition::Revision(revision) => Some(Condition::Revision {
            key: key.clone(),
            revision,
        }),
    };
    let conditions = condition.into_iter().collect();
    let txn = Transaction::new(conditions, vec![Operation::Put { key, value }]);
    let answer = send_in_a_place(h, adds, txn).await;
    answer.map_err(|e| match e {
        StoreError::ConditionFailed { failed } => StoreError::PreconditionFailed {
            current: failed.first().and_then(|f| f.current),
        },
        e => e,
    })
}

/// [`Store::local_get`] off the async threads: a blocking point read of this replica's database.
async fn from_its_copy(store: &Store, key: &Key) -> Result<torngat_store::LocalRead, StoreError> {
    let (store, key) = (store.clone(), key.clone());
    tokio::task::spawn_blocking(move || store.local_get(&key))
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(e)))?
}

/// Why a read index source gave no set: a bound passed, as itself; anything else is logged, and
/// `Unavailable`.
fn set_failure(e: ReadIndexError) -> StoreError {
    if let Some(StoreError::SetTooLarge(bound)) = e.downcast_ref() {
        return StoreError::SetTooLarge(*bound);
    }
    tracing::info!(error = %e, "a read of a set behind the leader failed");
    StoreError::Unavailable
}

impl Leadership for Seam {
    fn id(&self) -> NodeId {
        self.view().id()
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.view().known_leader()
    }
}

impl Kv for Seam {
    fn get(&self, key: &Key) -> impl Future<Output = Result<Option<Versioned>, StoreError>> + Send {
        Seam::get(self, key)
    }
    fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> impl Future<Output = Result<Rows, StoreError>> + Send {
        Seam::list(self, prefix, start_after, limit)
    }
    fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> impl Future<Output = Result<(Rows, Option<u64>), StoreError>> + Send {
        Seam::read_prefixes(self, prefixes)
    }
    fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::put(self, key, value, precondition)
    }
    fn delete(
        &self,
        key: Key,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::delete(self, key, precondition)
    }
    fn transact(&self, txn: Transaction) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::transact(self, txn)
    }
    fn confirm_leader(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        Seam::confirm_leader(self)
    }
}

/// Raft's view of one replica, as the serving program may see it: who it is, who leads, whether
/// it votes, how far it applied. No key and no value; nothing it gives changes Raft. In the second
/// form, what `Describe` and the server's last view said; without a connection it fails closed
/// (no leader known, not the leader, not a voter).
#[derive(Clone)]
pub struct View(ViewForm);

#[derive(Clone)]
enum ViewForm {
    Here(Store),
    There(client::Client),
}

impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("View")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// The changes of a replica's Raft view ([`View::changes`]).
pub struct Changes(ChangesForm);

enum ChangesForm {
    Here(openraft::alias::WatchReceiverOf<TypeConfig, openraft::RaftMetrics<TypeConfig>>),
    /// The client's view, and whether the server said Raft stopped.
    There(client::ViewChanges),
}

impl std::fmt::Debug for Changes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Changes")
    }
}

impl Changes {
    /// Whether Raft stopped on this replica (the store closes, or a fault): no change comes. In
    /// the second form, whether the server said so.
    pub fn stopped(&self) -> bool {
        match &self.0 {
            ChangesForm::Here(m) => m.borrow_watched().running_state.is_err(),
            ChangesForm::There(c) => c.stopped(),
        }
    }

    /// Waits for the next change: `false` once none can come. In the second form a change is
    /// each view received, and the connection lost; `false` once the client is gone.
    pub async fn changed(&mut self) -> bool {
        match &mut self.0 {
            ChangesForm::Here(m) => m.changed().await.is_ok(),
            ChangesForm::There(c) => c.changed().await,
        }
    }
}

impl View {
    pub fn id(&self) -> NodeId {
        match &self.0 {
            ViewForm::Here(s) => s.id(),
            ViewForm::There(c) => c.id(),
        }
    }

    /// As [`Store::known_leader`].
    pub fn known_leader(&self) -> Option<NodeId> {
        match &self.0 {
            ViewForm::Here(s) => s.known_leader(),
            ViewForm::There(c) => c.known_leader(),
        }
    }

    /// As [`Store::believes_leader`].
    pub fn believes_leader(&self) -> bool {
        match &self.0 {
            ViewForm::Here(s) => s.believes_leader(),
            ViewForm::There(c) => c.believes_leader(),
        }
    }

    /// Whether this replica is a voter of the effective membership ([`Store::membership`]).
    pub fn votes(&self) -> bool {
        match &self.0 {
            ViewForm::Here(s) => s.membership().voters.contains(&s.id()),
            ViewForm::There(c) => c.votes(),
        }
    }

    /// As [`Store::group`].
    pub fn group(&self) -> GroupView {
        match &self.0 {
            ViewForm::Here(s) => s.group(),
            ViewForm::There(c) => c.group(),
        }
    }

    /// As [`Store::progress`]: for diagnostics only.
    pub fn progress(&self) -> (u64, u64, u64) {
        match &self.0 {
            ViewForm::Here(s) => s.progress(),
            ViewForm::There(c) => c.progress(),
        }
    }

    /// The longest election timeout of Raft's settings.
    pub fn election_timeout_max(&self) -> Duration {
        match &self.0 {
            ViewForm::Here(s) => Duration::from_millis(s.raft().config().election_timeout_max),
            ViewForm::There(c) => c.election_timeout_max(),
        }
    }

    /// The changes of this view, from now.
    pub fn changes(&self) -> Changes {
        Changes(match &self.0 {
            ViewForm::Here(s) => ChangesForm::Here(s.raft().metrics()),
            ViewForm::There(c) => ChangesForm::There(c.view_changes()),
        })
    }

    /// Waits until this replica has applied every entry up to `index`, at most until `deadline`
    /// (Raft's own wait, as the node index waited before S2-2: it reads nothing after it, so it is
    /// not the client's wait before a local read, whose callers the store's tests pin): `false` at
    /// the deadline or once Raft stops. In the second form the server's (`WaitApplied`).
    pub async fn applied_up_to(&self, index: u64, deadline: tokio::time::Instant) -> bool {
        match &self.0 {
            ViewForm::Here(s) => {
                let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
                s.raft()
                    .wait(Some(wait))
                    .applied_index_at_least(
                        Some(index),
                        "the identities' read is queued for the watch",
                    )
                    .await
                    .is_ok()
            }
            ViewForm::There(c) => c.applied_up_to(index, deadline).await,
        }
    }
}

#[cfg(test)]
mod tests;
