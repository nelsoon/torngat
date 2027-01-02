//! Which of the controller's programs makes each store call, and which keys each touches
//! (#144 step 2, S2-1 and S2-2; #571; docs/ARCHITECTURE.md, "The controller's three programs").
//!
//! Step 2 splits the controller: the store and the keys stay in the controller program; the control
//! and join endpoints and the node index are the serving program's (`torngatd serve`, a process of
//! its own since S2-6e); the leader's passes over resources go to the scheduling program (`torngatd
//! schedule`, a process of its own since S2-8c); and the two sides of the API to a program each
//! (`torngatd tenant` and `torngatd platform`, since #571). The four reach the store only through the
//! controller program, each over a socket of its own and under a list of the key prefixes it may read
//! and write, and the keys only through named operations. Their code reaches the store through its
//! handle, `torngat_seam::Seam`, whose calls are checked in the controller program against its
//! caller's lists (`torngat_seam::Caller::reads`, `writes`).
//!
//! This file is the map for that split, kept true by the code itself:
//! - every function outside `crates/store` that calls the store, or names a store key, has a side
//!   ([`SIDES`], [`FUNCTIONS`]); one in a new file that no path of [`SIDES`] covers, or a new
//!   one in a file without a path there, fails `every_store_call_site_has_a_side` (a path is a
//!   prefix: a new file under a directory's path, or a new function in a file with a path, takes
//!   that side without failing);
//! - the key prefixes that the serving program, the API's two and the scheduling program read and
//!   write are pinned ([`SERVING_READS`] and the five others); a change fails
//!   `the_key_prefixes_of_each_side_are_pinned`, and so does a store call of one of them that
//!   touches keys and names none, unless [`KEYLESS`] says where its keys come from;
//! - a function of the serving side or of the API calls no method of the store and names no store,
//!   only its handle (`the_serving_side_calls_no_store_but_through_the_seam`); the serving side's keys
//!   are its handle's lists, each way (`the_serving_side_s_keys_are_on_the_seam_s_lists`), and the
//!   API's are on those of its callers (`the_api_s_sides_keys_are_on_their_callers_lists`);
//! - the serving code hands the store to nothing: the accessor of the operations not built yet,
//!   `Seam::unbuilt_operation`, went with S2-3c, and a use of it would be listed with the pull
//!   request that removes it ([`UNBUILT`], empty,
//!   `each_unbuilt_operation_is_listed_with_the_pr_that_builds_it`); the serving files name no
//!   store, key or key holder (`the_serving_program_names_no_key_and_no_store_file`).
//!
//! - since S2-4b, the same for the scheduling side: a function of it calls no method of the store,
//!   names no store, and calls no `raft()` and no `local_` read, only its handle
//!   (`the_scheduling_side_calls_no_store_but_through_the_seam`); its keys are on the scheduling
//!   caller's lists (`the_scheduling_side_s_keys_are_on_the_seam_s_lists`); its files name no key,
//!   no CA and no link (`the_scheduling_side_names_no_key_no_ca_and_no_link`) and, since S2-8c, no
//!   listener, no upload and no TCP
//!   (`the_scheduling_program_names_no_listener_no_upload_and_no_tcp`); and the scheduling
//!   round and the controller's own loop have one side each (`each_round_has_one_side`).
//!
//! The boundary of each side is its handle's checks at run time, not this scan: the scan is
//! compared with the handle's lists.
//!
//! It is a scan of text, not of types. What it reads: the production code of every crate under
//! `crates/` but the store (the module tree from each crate's roots, `src/lib.rs`, `src/main.rs`
//! and `src/bin/`, without any item under a `#[cfg(..)]` that names `test`, or under an
//! attribute whose path ends in `test`, `#[tokio::test(..)]` included). A **store call** is a call
//! of a method of `torngat_store::Store` on a name bound to a store in that file (`store`, a
//! parameter, field or `let` whose type holds `Store` anywhere, `&'a Store` and
//! `Option<Arc<Mutex<Store>>>` alike, a `let` that clones one), or `torngat_store::applied_rows`,
//! `torngat_store::lock`, `Store::open`; or a call of a method of `torngat_seam::Seam` on a name
//! bound to a handle (`seam`, or one whose type holds `Seam` or `Kv`: `&impl Kv`, the trait the
//! store and the handle share, or `Authorized`, what a request of the API writes with). A store call made through a handle is not a call of the store
//! itself (`direct`). A **key name** is a string literal of a keyspace that
//! opens a call or a tuple, followed by its segments (`Key::new("platform", ["nodes", ..])`,
//! `("platform", ["bootchecks", ..])`,
//! `keyspace: "platform", segment: "nodes"`), or a constant or a key-making function (one that
//! returns a `Key`, a `Prefix` or a path of `&str`) that holds one. A function that makes a key
//! and touches no store is not a site; the site is the function that uses the key. A function's
//! keys are those it names, and those of the key-making functions it calls; it **writes** if it
//! calls a method of the store that takes a precondition or a transaction (a conditional write),
//! or calls a function that writes. The store's methods and the handle's are read from their
//! sources.
//!
//! A method or an associated function (`x.f()`, `Type::f()`) is followed by its name only, to
//! the functions of that name in the crate's `impl` and `trait` blocks: to the key-making ones,
//! or to all of them for a method of a constant that names a key (`NETWORKS.create(..)`).
//!
//! What it misses, said plainly: a write done behind any other method counts only where the store
//! is called; a key made by a method of another crate is not seen; two methods of one name in a
//! crate both count; a free function reached through a re-export
//! (`torngat_controller::finish_deletes_once`, re-exported from `deletes`; those of the agent's
//! root are followed) or a glob import is not followed; functions of one name in one file are one
//! site (their sides, their keys and the keyless check merged); a store under a type alias or
//! behind an accessor (`ctl.store()`) is not a binding; a key put into a value (a transaction) by
//! a function that does not write counts as read only (`platform/bootchecks`, deleted with a node
//! by the API); a store reached under another name than those above; a key passed as a value from
//! a function of one side to a function of another counts for the side that names it; a page's read
//! through a function that is given the prefix is a keyed call of its caller only for those of
//! [`PAGE_READS`]. Keys are told apart by keyspace, and by their first segment
//! in `platform` and `keys` (their second in `platform/settings` and `platform/raft`); a prefix
//! read whole shows as `platform/raft/`. A function that writes counts every key it names as
//! written, also those it only reads or puts in a condition. A store named by a function that is
//! not a site (it calls no method of the store or the handle and names no key, such as one that
//! hands the store to another crate) is checked only where a site does it:
//! none is known since #144 S2-6e (a member's ask for its API certificate goes through
//! `Server.Certificate` on the handle, as a voter's does since Q364 c).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use torngat_seam::Caller;

/// The program that makes a call once the controller is split (docs/ARCHITECTURE.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// `torngatd controller`: its own work (Raft, membership, the keys' housekeeping, the
    /// offline commands' controller half).
    Controller,
    /// `torngatd controller`, as one of its named operations, asked by another program
    /// (one of [`OPERATIONS`]).
    Op(&'static str),
    /// `torngatd serve`: the nodes' requests, the joins, the node index and the consoles.
    Serving,
    /// `torngatd tenant` and `torngatd platform`, each with a side of the API (#571). Which of the two
    /// runs a file's functions is [`api_sides`]'s to say.
    Api,
    /// `torngatd schedule`.
    Scheduling,
}

use Side::{Api, Controller, Op, Scheduling, Serving};
use torngat_api::tenancy::RESERVED_ORGANIZATION_NAMES;

/// The named operations of the controller program, by the spec of step 2 (5.3, part 3), and the
/// three of S2-2 (owner's decisions Q320 a, Q322 a, Q323 a, Q332 a on #144). A side [`Op`] names
/// one of these.
const OPERATIONS: &[&str] = &[
    "AdminKeys.Replace",
    "Backup.Make",
    "Join.*",
    "Level.Hold",
    "Member.FirstCertificates",
    "Members.*",
    "Node.ProveBoot",
    "Node.RenewCertificate",
    "Node.RenewalToken",
    "Node.Remove",
    "Project.End",
    "Provider.OpenSecret",
    "Provider.SealSecret",
    "Quota.Use",
    "Scheduler.State",
    "Server.Certificate",
    "Uid.New",
    "Volume.DestroyKey",
    "Volume.Key",
];

/// The side of every function of the files under each path; the longest path that matches wins.
/// A file under no path lists each of its functions in [`FUNCTIONS`].
const SIDES: &[(&str, &[Side])] = &[
    ("crates/apiserver/src/", &[Api]),
    // The platform's own organization (#553): made by `init` and `restore`, and by the operators'
    // program of a leader that finds none.
    (
        "crates/apiserver/src/tenancy/platform.rs",
        &[Controller, Api],
    ),
    // The peer transport is the controller program's, by its directory: a new file or function
    // there takes that side without failing; only a key it adds to the serving or the
    // scheduling side is seen.
    ("crates/peer/src/", &[Controller]),
    // The seam: its checks are the controller program's (the server's side of each call); each
    // operation is its own; what is on a node is checked by the API and again by `Node.Remove`.
    ("crates/seam/src/lib.rs", &[Controller]),
    // The fence's table of each store (#144 S2-4b): the handle's, behind the scheduling caller's
    // calls. `Table::of` calls `store.raft().config()`, only to know a store by its Raft's
    // settings (the `Arc` openraft keeps): no read, no write, no other call of the store.
    ("crates/seam/src/fence.rs", &[Controller]),
    // The rule on an organization's state key for the customers' API, checked there too (#571).
    ("crates/seam/src/organization_state.rs", &[Controller]),
    // The rule on what the customers' API writes of customers' resources, likewise, and the uids it
    // is given for them (#571).
    ("crates/seam/src/customers_write.rs", &[Controller]),
    // The rule on what the serving program writes of a node's record, likewise.
    ("crates/seam/src/node_record.rs", &[Controller]),
    ("crates/seam/src/issued.rs", &[Controller, Op("Uid.New")]),
    // What the customers' API reads of a platform image, cut there too (#571).
    ("crates/seam/src/platform_images.rs", &[Controller]),
    // The seam's server (S2-5b): the controller program's side of the socket; every store call
    // it makes is a call of the handle it is given (`the_server_holds_no_list_and_no_rule`).
    ("crates/seam/src/server/", &[Controller]),
    // The calls that another controller passes on, answered as the server does: each store call is one
    // of the customers' handle (#571).
    ("crates/seam/src/passed_on.rs", &[Controller]),
    ("crates/seam/src/on_node.rs", &[Api, Op("Node.Remove")]),
    // The write that removes an instance's record (#602): the API's for one on no node, the
    // delete pass's for the others.
    ("crates/seam/src/remove_instance.rs", &[Api, Scheduling]),
    // What an organization holds (#145): its records, read from this replica's copy, and their watch;
    // and the check of a customer's write against its limits, in the write's own call.
    ("crates/seam/src/ledger.rs", &[Controller, Op("Quota.Use")]),
    ("crates/seam/src/ledger/places.rs", &[Controller]),
    // The operations of S2-3c (#144): the administrator keys' write; the six on member records.
    // (`Level.Hold`, `crates/seam/src/operations/level.rs`, names no key and calls no store
    // method itself: `torngat_members::level::set_hold` does, so the file decides no site.)
    (
        "crates/seam/src/operations/admin_keys.rs",
        &[Op("AdminKeys.Replace")],
    ),
    ("crates/seam/src/operations/members.rs", &[Op("Members.*")]),
    (
        "crates/seam/src/operations/project.rs",
        &[Op("Project.End")],
    ),
    ("crates/seam/src/operations/remove.rs", &[Op("Node.Remove")]),
    (
        "crates/seam/src/operations/renewal.rs",
        &[Op("Node.RenewalToken")],
    ),
    (
        "crates/seam/src/operations/volume.rs",
        &[Op("Volume.DestroyKey")],
    ),
    // The daemon by file (start-up, the controllers' meeting, the offline commands' controller
    // half, recovery, the backup), so that a new file there fails until it is given a side.
    ("crates/torngatd/src/backup.rs", &[Controller]),
    // The server certificates (#144 Q364 c): the serving program's and, since #571, those of the two
    // programs of the API, each of which asks `Server.Certificate` on its handle (and `run_void`'s, on
    // the function itself).
    ("crates/torngatd/src/certs.rs", &[Serving, Api]),
    ("crates/torngatd/src/main.rs", &[Controller]),
    ("crates/torngatd/src/meeting.rs", &[Controller]),
    ("crates/torngatd/src/member.rs", &[Controller]),
    (
        "crates/torngatd/src/offline/controller_half.rs",
        &[Controller],
    ),
    ("crates/torngatd/src/program.rs", &[Controller]),
    ("crates/torngatd/src/promotion.rs", &[Controller]),
    ("crates/torngatd/src/recover.rs", &[Controller]),
    ("crates/torngatd/src/reset.rs", &[Controller]),
    // The operators' program's start, and the member records that it and the serving program read
    // (#571).
    ("crates/torngatd/src/known_members.rs", &[Serving, Api]),
    ("crates/torngatd/src/platform.rs", &[Api]),
    ("crates/controller/src/boot.rs", &[Controller]),
    ("crates/controller/src/controller_keys.rs", &[Controller]),
    ("crates/controller/src/deletes.rs", &[Scheduling]),
    ("crates/controller/src/disks.rs", &[Scheduling]),
    // The controller's own loop (#144 S2-4b): the passes that stay with the keys, on its store.
    ("crates/controller/src/housekeeping.rs", &[Controller]),
    ("crates/controller/src/images.rs", &[Scheduling]),
    ("crates/controller/src/interfaces.rs", &[Scheduling]),
    ("crates/controller/src/join.rs", &[Op("Join.*")]),
    // The join endpoint's serving half (#144 S2-3a-2): it asks the join's operations on its
    // handle.
    ("crates/controller/src/join_service.rs", &[Serving]),
    ("crates/controller/src/level.rs", &[Controller]),
    // The local channel (#571 AS-4): the node-facing program looks up a console's node itself.
    ("crates/controller/src/local_channel.rs", &[Serving]),
    ("crates/controller/src/member_certs.rs", &[Controller]),
    ("crates/controller/src/membership.rs", &[Controller]),
    ("crates/controller/src/node_index", &[Serving]),
    ("crates/controller/src/node_refs.rs", &[Scheduling]),
    ("crates/controller/src/ops.rs", &[Scheduling]),
    (
        "crates/controller/src/provider_secrets.rs",
        &[Op("Provider.SealSecret"), Op("Provider.OpenSecret")],
    ),
    ("crates/controller/src/reachability.rs", &[Scheduling]),
    ("crates/controller/src/removals.rs", &[Scheduling]),
    // The scheduling code's context and its round (#144 S2-4b): through the scheduling caller's
    // handle.
    ("crates/controller/src/sched.rs", &[Scheduling]),
    ("crates/controller/src/scheduler.rs", &[Scheduling]),
    ("crates/controller/src/scheduler/", &[Scheduling]),
    ("crates/controller/src/service.rs", &[Serving]),
    ("crates/controller/src/storage.rs", &[Scheduling]),
    ("crates/controller/src/sync_", &[Serving]),
    ("crates/controller/src/tpm_roots.rs", &[Controller]),
    // The clean-up of each controller's own uploads (#443): with the uploads, the programs' of the
    // API (#571); it reads the images and writes no key.
    ("crates/controller/src/uploads.rs", &[Api]),
    ("crates/controller/src/volume_keys.rs", &[Op("Volume.Key")]),
];

/// Functions whose side is not their path's: (file, function, sides). Functions of one name in
/// one file are one entry.
const FUNCTIONS: &[(&str, &str, &[Side])] = &[
    // The controller's start: it gives its handle the operations that sign (#144 S2-3a-1).
    ("crates/controller/src/lib.rs", "with_ca", &[Controller]),
    // Node identities: read by every control call, written by the join, the renewal and the
    // controller's housekeeping.
    (
        "crates/controller/src/identity.rs",
        "check_enrolled",
        &[Serving],
    ),
    ("crates/controller/src/identity.rs", "enroll", &[Controller]),
    (
        "crates/controller/src/identity.rs",
        "expire_renewal_token",
        &[Controller],
    ),
    (
        "crates/controller/src/identity.rs",
        "expire_renewal_tokens_once",
        &[Controller],
    ),
    // Read by `Register` (the serving side), the join, the renewal's operation (through
    // `caller_identity`, #144 S2-3a-1) and the controller's renewal of its own node (`resign_due`).
    (
        "crates/controller/src/identity.rs",
        "identity_record",
        &[
            Serving,
            Controller,
            Op("Join.*"),
            Op("Node.RenewCertificate"),
        ],
    ),
    (
        "crates/controller/src/identity.rs",
        "redeem",
        &[Op("Join.*")],
    ),
    (
        "crates/controller/src/identity.rs",
        "reissue_if",
        &[Op("Join.*"), Op("Node.RenewCertificate")],
    ),
    (
        "crates/controller/src/identity.rs",
        "warn_expiring_once",
        &[Controller],
    ),
    // Images: the report handler is the serving program's; the volume key reads what imports.
    (
        "crates/controller/src/images.rs",
        "filling_on",
        &[Op("Volume.Key")],
    ),
    (
        "crates/controller/src/images.rs",
        "importing_on",
        &[Op("Volume.Key")],
    ),
    (
        "crates/controller/src/images.rs",
        "report_image",
        &[Serving],
    ),
    ("crates/controller/src/images.rs", "settings", &[Serving]),
    // The operations that sign (#144 S2-3a-1): the renewal reads the node record itself; the
    // first certificates are `member_certs::issue`'s.
    (
        "crates/controller/src/signing.rs",
        "renew_certificate",
        &[Op("Node.RenewCertificate")],
    ),
    // Member certificates: the first ones and the server certificates are operations; a peer's
    // renewal comes in on the peer port.
    (
        "crates/controller/src/member_certs.rs",
        "enrolled",
        &[Controller, Op("Server.Certificate")],
    ),
    (
        "crates/controller/src/member_certs.rs",
        "issue",
        &[Op("Member.FirstCertificates")],
    ),
    (
        "crates/controller/src/member_certs.rs",
        "issue_api",
        &[Op("Server.Certificate")],
    ),
    // The removal of members stays with the controller program; that of compute is a pass.
    (
        "crates/controller/src/removals.rs",
        "members_once",
        &[Controller],
    ),
    // `create_first_node`: `init` and `restore`, offline.
    (
        "crates/controller/src/service.rs",
        "create_first_node",
        &[Controller],
    ),
    // What ends a delete's operation, in its caller's write: the last step of a volume's delete is the
    // serving program's (`remove_volume`), an instance's and an image's are passes.
    (
        "crates/controller/src/ops.rs",
        "finish",
        &[Serving, Scheduling],
    ),
    // Storage: the report handlers are the serving program's; two helpers serve both.
    (
        "crates/controller/src/storage.rs",
        "get",
        &[Serving, Scheduling],
    ),
    (
        "crates/controller/src/storage.rs",
        "modify",
        &[Serving, Scheduling],
    ),
    (
        "crates/controller/src/storage.rs",
        "node_volume",
        &[Serving],
    ),
    (
        "crates/controller/src/storage.rs",
        "remove_volume",
        &[Serving],
    ),
    (
        "crates/controller/src/storage.rs",
        "report_pool",
        &[Serving],
    ),
    (
        "crates/controller/src/storage.rs",
        "report_volume",
        &[Serving],
    ),
    // Volume keys: the release is an operation; the platform key's load and the destruction of
    // keys whose volume is gone are the controller program's. The last step of a volume's
    // deletion destroys its key through `Volume.DestroyKey` (S2-2, `crates/seam`). Whether a
    // volume's key was destroyed is read by the controller program only, which answers the
    // scheduling caller's question with it (`VolumeKeyQuestions`, Q459 a, S2-4a); the placement of
    // a volume asks that question (S2-4b).
    (
        "crates/controller/src/volume_keys.rs",
        "destroy_if_gone",
        &[Controller],
    ),
    (
        "crates/controller/src/volume_keys.rs",
        "destroy_volume_keys_once",
        &[Controller],
    ),
    (
        "crates/controller/src/volume_keys.rs",
        "is_destroyed",
        &[Controller],
    ),
    (
        "crates/controller/src/volume_keys.rs",
        "load_platform_key",
        &[Controller],
    ),
    // Asked by the operations that make or end a project's key (#553) or a volume's (#571).
    (
        "crates/seam/src/project_key.rs",
        "any",
        &[Op("Project.End"), Op("Volume.Key"), Op("Volume.DestroyKey")],
    ),
    (
        "crates/seam/src/project_key.rs",
        "is_a_system_project_s",
        &[Op("Project.End"), Op("Volume.Key")],
    ),
    // The members crate is a library: each function has its callers' sides.
    (
        "crates/members/src/admit.rs",
        "admissible",
        &[Api, Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/admit.rs",
        "controller_checks",
        &[Api, Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/admit.rs",
        "get",
        &[Api, Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/cleared.rs",
        "clear_report_time",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/cleared.rs",
        "end_wait_as",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/cleared.rs",
        "mark_while",
        &[Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/cleared.rs",
        "report_time",
        &[Op("Members.*")],
    ),
    ("crates/members/src/level.rs", "read", &[Api, Controller]),
    (
        "crates/members/src/level.rs",
        "set_hold",
        &[Op("Level.Hold")],
    ),
    (
        "crates/members/src/lib.rs",
        "cleared",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "counter",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "create_while",
        &[Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/lib.rs",
        "current",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "first",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "from_rows",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "make_controller",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/lib.rs",
        "pinned",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "raise",
        &[Controller, Op("Members.*")],
    ),
    ("crates/members/src/lib.rs", "read", &[Controller]),
    ("crates/members/src/lib.rs", "read_view", &[Serving, Api]),
    (
        "crates/members/src/lib.rs",
        "readable",
        &[Serving, Api, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "set_address",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/removal.rs",
        "change",
        &[Api, Scheduling],
    ),
    // The members crate, the rest: the first member, the level's first write and raise, the peer
    // key pins, the recovery record and a restore are the controller program's (`init`,
    // `restore`, `recover`, its passes); a member's state is changed by its passes and by the
    // API's member writes (an operation). Who leads (`leader.rs`) is read through
    // `torngat_store::Leadership` since S2-2, of the store or of the serving program's handle: no
    // store call.
    ("crates/members/src/level.rs", "raise", &[Controller]),
    ("crates/members/src/level.rs", "write_first", &[Controller]),
    (
        "crates/members/src/lib.rs",
        "change_state",
        &[Controller, Op("Members.*")],
    ),
    ("crates/members/src/lib.rs", "init_first", &[Controller]),
    ("crates/members/src/lib.rs", "mark_keys_sent", &[Controller]),
    ("crates/members/src/lib.rs", "restore", &[Controller]),
    ("crates/members/src/lib.rs", "set_first", &[Controller]),
    ("crates/members/src/peerkeys.rs", "pin", &[Controller]),
    // The write of the operations that rest on a request's decision (#556), and of a member record's
    // state and a cleared mark for whoever writes one.
    (
        "crates/members/src/proved.rs",
        "put",
        &[
            Controller,
            Op("Level.Hold"),
            Op("Members.*"),
            Op("Node.RenewalToken"),
        ],
    ),
    (
        "crates/members/src/recovery.rs",
        "read_recovery",
        &[Controller],
    ),
    ("crates/members/src/recovery.rs", "recover", &[Controller]),
    (
        "crates/members/src/recovery.rs",
        "update_recovery",
        &[Controller],
    ),
    (
        "crates/members/src/recovery.rs",
        "write_recovery",
        &[Controller],
    ),
    // The history: made by the node index (serving) and `init`; made again only by a restore and
    // a recovery, offline.
    (
        "crates/controller/src/sync_history.rs",
        "replace_history",
        &[Controller],
    ),
    // The backup is an operation; the restore is an offline command's controller half.
    (
        "crates/torngatd/src/backup.rs",
        "make",
        &[Op("Backup.Make")],
    ),
];

// The lists below are what the code does. The serving side's are held by the handle's lists
// (`the_serving_side_s_keys_are_on_the_seam_s_lists`); since S2-2 it reads no `keys/` and of
// `platform/raft` the member view's parts and the peer key pins (`Register` chooses a member's
// removal step from its own pin; the node index tells a joining member the leader's pin, a
// digest of a public key), and it writes no
// identity (a renewal token and a node's deletion are `Node.RenewalToken` and `Node.Remove`).
// The scheduling side's are held by the scheduling caller's lists since S2-4b
// (`the_scheduling_side_s_keys_are_on_the_seam_s_lists`): it reads no `keys/` (whether a volume's
// key was destroyed is a question to the controller program, Q459 a). Since #144 S2-4n it writes
// no provider network: an address is given in the network's allocation record, under `network/`,
// and the provider network's key is only in the transaction's condition, made by a function that
// reads (`interfaces::pool_of`). `platform/volumetypes` in SCHEDULING_WRITES is the scan's
// over-count (read only, in functions that write: [`SCHEDULING_READ_ONLY`]).

/// Functions of the serving or the scheduling side that call a method of the store that touches
/// keys and name no key: the key comes from a parameter or a value, or the call reads every key,
/// so the lists below cannot show what it touches. Each says where its keys come from: (file,
/// function, why).
const KEYLESS: &[(&str, &str, &str)] = &[
    (
        "crates/apiserver/src/auth/browser.rs",
        "replace",
        "its callers': the session that a browser binds (`torngat_iam`'s path of its id), on itself as it was \
         read, and for a switch on what its two organizations say of each other (`external::both`)",
    ),
    (
        "crates/apiserver/src/auth/passkey.rs",
        "commit",
        "its callers': the super admin's session, its record with a passkey's counter, and that record \
         as a code's use makes it, with the organization's state",
    ),
    (
        "crates/apiserver/src/auth/exchange.rs",
        "commit",
        "its `At`'s: sessions of an organization or switches there (`torngat_iam`'s paths) and their count, on what \
         its callers read with them",
    ),
    (
        "crates/apiserver/src/auth/exchange.rs",
        "replace",
        "its `At`'s: the session that is renewed (`torngat_iam`'s path of its id), on itself as it was read, its \
         provider's record and its organization's state",
    ),
    (
        "crates/apiserver/src/platform/super_admin_codes.rs",
        "make",
        "`torngat_iam`'s paths of the super admin and of its code, of the organization in the path",
    ),
    (
        "crates/apiserver/src/auth/proof.rs",
        "get",
        "the key of its caller: the handle that a request writes with, on the proof of its decision",
    ),
    (
        "crates/apiserver/src/auth/proof.rs",
        "list",
        "the key of its caller: the handle that a request writes with, on the proof of its decision",
    ),
    (
        "crates/apiserver/src/auth/proof.rs",
        "read_prefixes",
        "the key of its caller: the handle that a request writes with, on the proof of its decision",
    ),
    (
        "crates/apiserver/src/auth/proof.rs",
        "transact",
        "the key of its caller: the handle that a request writes with, on the proof of its decision",
    ),
    (
        "crates/apiserver/src/pages.rs",
        "rows",
        "the prefix of its caller, a list, which names it or is here itself (`PAGE_READS`)",
    ),
    (
        "crates/apiserver/src/pages.rs",
        "read",
        "the prefix of its caller, as `rows`",
    ),
    (
        "crates/apiserver/src/pages.rs",
        "picked",
        "the prefix of its caller, a list, as `rows`",
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "page",
        "the prefix of its caller, as `rows` of `pages.rs`",
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "target_exists",
        "the key of the `Kind` its caller creates, an instance's or an image's",
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "list",
        "the prefix of its caller, as `rows` of `pages.rs`",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "found",
        "the prefix of the `Kind` it is a method of, named by the constant it is called on",
    ),
    (
        "crates/apiserver/src/catalog.rs",
        "list",
        "the platform's objects of the `Kind` given, named by its caller's constant (`IMAGES`, `TYPES`, `PROVIDER_NETWORKS`)",
    ),
    (
        "crates/apiserver/src/platform/placement.rs",
        "list",
        "the prefix of the `Kind` given, named by its caller's constant (`INSTANCES`, `VOLUMES`, `IMAGES`), or the part of it \
         of one organization or project",
    ),
    (
        "crates/apiserver/src/suspensions.rs",
        "page",
        "the prefix of its caller: the suspensions in force or those resumed, all or those of an organization or project",
    ),
    (
        "crates/apiserver/src/identity_providers.rs",
        "list_of",
        "the providers of the `Owner` it is given, as `has_room`",
    ),
    (
        "crates/apiserver/src/suspensions.rs",
        "find_row",
        "the prefix of its caller: the suspensions in force (`holds::prefix`), or the instances of an organization or project (`instances_of`)",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "any_keyed",
        "the prefix of its caller: a `Kind`'s (`any`), the nodes' (`delete_node`)",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "create_on_platform",
        "the key of the `Kind` it is a method of, named by the constant it is called on, and its volume type's as a condition (`TYPES`, from `type_as_read`)",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "delete",
        "the key of the `Kind` it is a method of, named by the constant it is called on",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "delete_later",
        "the key of the `Kind` it is a method of, named by the constant it is called on",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "find",
        "the key of the `Kind` it is a method of, named by the constant it is called on",
    ),
    (
        "crates/apiserver/src/crud.rs",
        "put_held",
        "the key in the `Change` its caller made: a `Kind`'s, named by the constant it is called on (`update`), or an instance's (`handlers.rs`); the limits' as a condition (`held`)",
    ),
    (
        "crates/apiserver/src/platform/nodes.rs",
        "remove_node",
        "the node's and its identity's keys, from `delete_node`",
    ),
    (
        "crates/apiserver/src/platform/nodes.rs",
        "role_write",
        "the node record's key, from its callers (a node's update, a member's spec)",
    ),
    (
        "crates/apiserver/src/platform/nodes.rs",
        "undecommission",
        "the node's key, from `delete_node` and `remove_node`",
    ),
    (
        "crates/apiserver/src/platform/node_records.rs",
        "read_together",
        "the keys and the prefix of its caller, `read`: the removals', the boot checks', the identities'; and of `list_suspensions`: the notes' (`holds::notes_prefix`)",
    ),
    (
        "crates/apiserver/src/identity_providers.rs",
        "has_room",
        "the keys of the `Owner` it is given, an organization's or the platform's, from the handler's `keys`",
    ),
    (
        "crates/apiserver/src/identity_providers.rs",
        "turn",
        "a key of the `Owner` it is given, as `has_room`",
    ),
    (
        "crates/apiserver/src/local_users.rs",
        "is_in",
        "`torngat_iam`'s path of a local user (`user_key`), of the organization whose eligibility is asked about",
    ),
    (
        "crates/apiserver/src/users.rs",
        "create_in",
        "`torngat_iam`'s paths of a local user: their name's (`name_key`), their record's and their code's, of the \
         organization in the path, with its state",
    ),
    (
        "crates/apiserver/src/users.rs",
        "act_in",
        "`torngat_iam`'s path of a local user's name (`name_key`), the new one of a rename, of the organization in \
         the path",
    ),
    (
        "crates/apiserver/src/users.rs",
        "read_one",
        "`torngat_iam`'s path of a local user's name (`name_key`), of the organization in the path",
    ),
    (
        "crates/apiserver/src/networks.rs",
        "exists",
        "the key of the `Kind` given, named by its caller's constant (`PROVIDER_NETWORKS`)",
    ),
    (
        "crates/apiserver/src/storage.rs",
        "require",
        "a volume type's or a pool's key (`TYPES`, `POOLS`), from its callers",
    ),
    (
        "crates/apiserver/src/platform/organizations.rs",
        "repeated",
        "the request record's key, from `create_organization`",
    ),
    (
        "crates/apiserver/src/platform/quotas.rs",
        "defaults",
        "`platform/settings/quotas` (`torngat_seam::quotas::defaults_key`)",
    ),
    (
        "crates/apiserver/src/platform/quotas.rs",
        "get_quota",
        "the organization's limits, `quotas/orgs/<org>` (`torngat_seam::quotas::org_key`)",
    ),
    (
        "crates/apiserver/src/platform/quotas.rs",
        "made",
        "one of the same two, from `change` and `put_settings`, or a project's, from `quotas.rs`",
    ),
    (
        "crates/apiserver/src/quotas.rs",
        "get_project_quota",
        "the project's limits, `quotas/projects/<org>/<project>` (`torngat_seam::quotas::project_key`)",
    ),
    (
        "crates/apiserver/src/tenancy/delete.rs",
        "record_at",
        "the record's key of the organization or project deleted, of its `Kind` (`record_of`)",
    ),
    (
        "crates/apiserver/src/tenancy/platform.rs",
        "ensure_platform_organization",
        "the record's key and the state key of the platform's own organization (`record_key`, `state_key`)",
    ),
    (
        "crates/apiserver/src/tenancy/in_folder.rs",
        "found",
        "the entries of a folder's list, as `list` read them, and the records and state keys of their projects (`record_key`, `state_key`)",
    ),
    (
        "crates/apiserver/src/tenancy/moves.rs",
        "read",
        "the record's key of the folder or project that is moved (`record_key`)",
    ),
    (
        "crates/controller/src/node_index.rs",
        "run",
        "the prefixes of the index's `Layout`, named in `Layout::new`",
    ),
    (
        "crates/controller/src/ops.rs",
        "complete",
        "an instance's key, held from the pass's view: that it is parked",
    ),
    (
        "crates/controller/src/ops.rs",
        "remove",
        "an operation's key, held from the pass's listing, and its request record's (`keys::request_of`)",
    ),
    (
        "crates/controller/src/removals.rs",
        "take_off",
        "an instance's key, held from the pass's listing",
    ),
    (
        "crates/controller/src/scheduler.rs",
        "list_all",
        "the prefix of its caller, a pass",
    ),
    (
        "crates/controller/src/scheduler/starts.rs",
        "answer",
        "an instance's key, held from the pass's view",
    ),
    (
        "crates/controller/src/service.rs",
        "assigned_instance",
        "an instance's key, from the report handler",
    ),
    (
        "crates/controller/src/storage.rs",
        "get",
        "the key of its caller: the storage pass, the report handlers",
    ),
    (
        "crates/controller/src/storage.rs",
        "modify",
        "the key of its caller: the storage pass, the report handlers",
    ),
    (
        "crates/members/src/admit.rs",
        "get",
        "the keys `admissible` and `controller_checks` name",
    ),
    (
        "crates/seam/src/on_node.rs",
        "any",
        "the prefix of its caller, `on_node`: the storage pools', the instances', the host networks', the images'",
    ),
];

/// What the serving program reads (keys named in its functions). Since S2-2 (owner's decisions
/// Q320 a to Q324 a): no `keys/`, and of `platform/raft` the member view's parts and the peer key
/// pins, never the whole prefix (no recovery record). Since #571 nothing that only the API reads
/// ([`API_READS`]).
const SERVING_READS: &[&str] = &[
    "compute",
    // The suspensions in force (#552): what each node is told of them.
    "holds/orgs",
    "images",
    "network",
    "ops",
    "platform/hostnetworks",
    "platform/nodeidentities",
    "platform/nodes",
    "platform/providernetworks",
    "platform/raft/cleared",
    "platform/raft/first",
    "platform/raft/members",
    "platform/raft/nextid",
    // The leader's pin, told to a joining member by the node index.
    "platform/raft/peerkeys",
    "platform/roleremovals",
    "platform/settings/images",
    "platform/settings/nodestreams",
    "platform/settings/nodewrites",
    "platform/storagepools",
    "platform/synchistory",
    "platform/volumetypes",
    "storage",
];
/// What the serving program writes (keys named in its functions that write). Since S2-2: no
/// `keys/` and no identity (`Volume.DestroyKey`, `Node.RenewalToken`, `Node.Remove`). Since #571
/// what nodes report and the store's history alone.
const SERVING_WRITES: &[&str] = &[
    "compute",
    "images",
    "ops",
    "platform/nodes",
    "platform/storagepools",
    "platform/synchistory",
    "storage",
];
/// What the two programs of the API read (#571), together: which of them may is checked by function
/// (`the_api_s_sides_keys_are_on_their_callers_lists`).
const API_READS: &[&str] = &[
    "compute",
    // The suspensions that were resumed, and those in force (#552).
    "holds/ended",
    "holds/orgs",
    // The codes of the organizations' super admin accounts (#557): of the operators' API to write.
    "iam/emergency/orgs",
    "iam/gone/orgs",
    "iam/gone/platform",
    "iam/orgs",
    // Whole: the API's gate, for its decisions (#556). Its parts: the platform's identity providers
    // (#557).
    "iam/platform",
    "iam/platform/providerchange",
    "iam/platform/providers",
    "iam/platform/state",
    "images",
    "network",
    "ops",
    "platform/bootchecks",
    // The operator's notes on suspensions (#552).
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
    "platform/settings/adminkeys",
    "platform/settings/boot",
    "platform/settings/images",
    "platform/settings/level",
    "platform/settings/newnodes",
    "platform/settings/nodestreams",
    "platform/settings/nodewrites",
    "platform/settings/tpm",
    "platform/storagepools",
    "platform/volumetypes",
    "storage",
    "tenancy",
];
/// What the two programs of the API write (#571), together, as [`API_READS`].
const API_WRITES: &[&str] = &[
    "compute",
    // The operator's suspensions (#552): resumed, in force, the notes on them.
    "holds/ended",
    "holds/orgs",
    "iam/gone/orgs",
    "iam/gone/platform",
    "iam/orgs",
    // Not its role bindings, which nothing writes yet.
    "iam/platform/providerchange",
    "iam/platform/providers",
    "iam/platform/state",
    "images",
    "network",
    "ops",
    "platform/holdnotes",
    "platform/hostnetworks",
    "platform/jointokens",
    // In a condition only ([`CONDITION_ONLY`]): never written.
    "platform/nodeidentities",
    "platform/noderegistrations",
    "platform/nodes",
    "platform/providernetworks",
    "platform/roleremovals",
    "platform/settings/boot",
    "platform/settings/images",
    "platform/settings/newnodes",
    "platform/settings/nodestreams",
    // The node write budget's setting (#158): the API writes it, the node-facing side reads it.
    "platform/settings/nodewrites",
    "platform/settings/tpm",
    "platform/storagepools",
    "platform/volumetypes",
    "storage",
    "tenancy",
];
/// What the scheduling program reads today.
const SCHEDULING_READS: &[&str] = &[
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
];
/// What the scheduling program writes today.
const SCHEDULING_WRITES: &[&str] = &[
    "compute",
    "images",
    "network",
    "ops",
    "platform/nodes",
    "platform/roleremovals",
    "platform/storagepools",
    "platform/volumetypes",
    "storage",
];

const KEYSPACES: &[&str] = &[
    "compute", "holds", "iam", "images", "keys", "network", "ops", "platform", "storage", "tenancy",
];

/// What a store call does: whether it writes (takes a `Precondition` or a `Transaction`: a
/// conditional write) and whether it touches keys (its signature names a `Key`, a `Prefix` or a
/// `Transaction`: a read, a write, a watch, a dump).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Method {
    writes: bool,
    keyed: bool,
}

/// The methods of `torngat_store::Store`, read from its source (the `pub` functions of `impl
/// Store` outside test code). Read rather than listed, so that a method added to the store is
/// seen at once (and so that this file names none of the methods other tests keep to listed
/// files).
fn store_methods(src: &str) -> BTreeMap<String, Method> {
    methods_of(src, "Store")
}

/// The methods of the serving program's handle, `torngat_seam::Seam`, read from its source as the
/// store's are.
fn seam_methods(src: &str) -> BTreeMap<String, Method> {
    methods_of(src, "Seam")
}

/// The `pub` functions of `impl <ty>` in `src`, outside test code.
fn methods_of(src: &str, ty: &str) -> BTreeMap<String, Method> {
    signatures_of(src, ty)
        .into_iter()
        .map(|(name, sig)| {
            let names = |w: &str| sig.iter().any(|x| is_ident(Some(x), w));
            let method = Method {
                writes: names("Precondition") || names("Transaction"),
                keyed: names("Key") || names("Prefix") || names("Transaction"),
            };
            (name, method)
        })
        .collect()
}

/// The `pub` functions of `impl <ty>` in `src`, outside test code, each with its signature's
/// tokens (from `fn`: its parameters and return type, up to the body).
fn signatures_of(src: &str, ty: &str) -> Vec<(String, Vec<Tok>)> {
    let (t, _) = strip_tests(&lex(src));
    let at = (0..t.len())
        .find(|&i| {
            is_ident(t.get(i), "impl") && is_ident(t.get(i + 1), ty) && is_punct(t.get(i + 2), '{')
        })
        .unwrap_or_else(|| panic!("impl {ty}"));
    let end = close(&t, at + 2);
    let mut out = Vec::new();
    let mut i = at + 3;
    while i < end {
        if is_punct(t.get(i), '{') {
            // A function's body: nothing in it is a method of the type.
            i = close(&t, i) + 1;
            continue;
        }
        let k = if is_ident(t.get(i + 1), "async") {
            i + 2
        } else {
            i + 1
        };
        if let (true, true, Some(Tok::Ident(name))) = (
            is_ident(t.get(i), "pub"),
            is_ident(t.get(k), "fn"),
            t.get(k + 1),
        ) {
            let body = (k..end).find(|&j| is_punct(t.get(j), '{')).unwrap_or(end);
            out.push((name.clone(), t[k..body].to_vec()));
            i = body;
            continue;
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// The scan.

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
    /// A number, a char literal, a lifetime.
    Other,
}

fn is_ident(t: Option<&Tok>, s: &str) -> bool {
    matches!(t, Some(Tok::Ident(x)) if x == s)
}

fn is_punct(t: Option<&Tok>, c: char) -> bool {
    t == Some(&Tok::Punct(c))
}

/// The tokens of Rust source, comments dropped.
fn lex(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let word = |i: usize| c[i].is_alphanumeric() || c[i] == '_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if ch.is_alphabetic() || ch == '_' {
            let s = i;
            while i < c.len() && word(i) {
                i += 1;
            }
            let w: String = c[s..i].iter().collect();
            if (w == "r" || w == "br") && matches!(c.get(i), Some('"' | '#')) {
                let mut hashes = 0;
                let mut j = i;
                while c.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if c.get(j) == Some(&'"') {
                    let start = j + 1;
                    let mut end = start;
                    while end < c.len()
                        && !(c[end] == '"' && (1..=hashes).all(|k| c.get(end + k) == Some(&'#')))
                    {
                        end += 1;
                    }
                    out.push(Tok::Str(c[start..end.min(c.len())].iter().collect()));
                    i = end + 1 + hashes;
                    continue;
                }
            }
            if w == "b" && matches!(c.get(i), Some('"' | '\'')) {
                // A byte string or byte: the literal follows.
                continue;
            }
            out.push(Tok::Ident(w));
        } else if ch.is_ascii_digit() {
            while i < c.len() && word(i) {
                i += 1;
            }
            out.push(Tok::Other);
        } else if ch == '"' {
            i += 1;
            let start = i;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            out.push(Tok::Str(c[start..i.min(c.len())].iter().collect()));
            i += 1;
        } else if ch == '\'' {
            if next == Some('\\') {
                i += 2;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if c.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                // A lifetime or a label.
                i += 1;
                while i < c.len() && word(i) {
                    i += 1;
                }
            }
            out.push(Tok::Other);
        } else {
            out.push(Tok::Punct(ch));
            i += 1;
        }
    }
    out
}

/// The index of the token that closes the bracket opened at `open`.
fn close(t: &[Tok], open: usize) -> usize {
    let mut depth = 0i32;
    for (k, tok) in t.iter().enumerate().skip(open) {
        match tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    t.len()
}

/// The index after the item that starts at `i`: after its `;` (or its `,`: a field, an arm, an
/// argument), after the `}` of its body, or at the `}` that closes the block around it.
fn item_end(t: &[Tok], i: usize) -> usize {
    // A declaration (`fn f<A, B>`) does not end at a comma; a field, an arm, an argument does.
    let mut s = i;
    if is_ident(t.get(s), "pub") {
        s += 1;
        if is_punct(t.get(s), '(') {
            s = close(t, s) + 1;
        }
    }
    let declaration = matches!(t.get(s), Some(Tok::Ident(w)) if [
        "async", "const", "enum", "extern", "fn", "impl", "macro_rules", "mod", "static",
        "struct", "trait", "type", "unsafe", "use",
    ]
    .contains(&w.as_str()));
    // A comma inside a type's `<..>` (`f: Map<A, B>,`) ends nothing.
    let mut angle = 0i32;
    let mut k = i;
    while k < t.len() {
        match &t[k] {
            Tok::Punct('<') => {
                angle += 1;
                k += 1;
            }
            Tok::Punct('>')
                if !is_punct(t.get(k.wrapping_sub(1)), '-')
                    && !is_punct(t.get(k.wrapping_sub(1)), '=') =>
            {
                angle = (angle - 1).max(0);
                k += 1;
            }
            Tok::Punct(';') => return k + 1,
            Tok::Punct(',') if !declaration && angle == 0 => return k + 1,
            Tok::Punct('}') => return k,
            Tok::Punct('{') => return close(t, k) + 1,
            Tok::Punct('(' | '[') => k = close(t, k) + 1,
            _ => k += 1,
        }
    }
    t.len()
}

/// Whether the tokens inside `#[..]` make the item test code.
fn is_test_attr(a: &[Tok]) -> bool {
    let negated = a.windows(3).any(|w| {
        is_ident(w.first(), "not") && is_punct(w.get(1), '(') && is_ident(w.get(2), "test")
    });
    let names_test = a.iter().any(|x| match x {
        Tok::Ident(s) => s == "test",
        Tok::Str(s) => s == "test-util",
        _ => false,
    });
    let cfg = is_ident(a.first(), "cfg");
    // `#[test]`, `#[tokio::test]`, `#[tokio::test(flavor = "multi_thread")]`: the attribute's
    // path, before its arguments, ends in `test`.
    let path = &a[..a
        .iter()
        .position(|x| is_punct(Some(x), '(') || is_punct(Some(x), '='))
        .unwrap_or(a.len())];
    let test_fn = path.last() == Some(&Tok::Ident("test".into()))
        && (path.len() == 1 || is_punct(path.get(path.len().wrapping_sub(2)), ':'));
    test_fn || (cfg && names_test && !negated)
}

/// `t` without its test items; the names of the modules declared (`mod x;`) outside them.
fn strip_tests(t: &[Tok]) -> (Vec<Tok>, Vec<String>) {
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if is_punct(t.get(i), '#') && is_punct(t.get(i + 1), '[') {
            let start = i;
            let mut test = false;
            while is_punct(t.get(i), '#') && is_punct(t.get(i + 1), '[') {
                let end = close(t, i + 1);
                test |= is_test_attr(&t[(i + 2).min(end)..end]);
                i = end + 1;
            }
            if test {
                i = item_end(t, i);
            } else {
                out.extend_from_slice(&t[start..i]);
            }
            continue;
        }
        out.push(t[i].clone());
        i += 1;
    }
    let mut mods = Vec::new();
    for k in 0..out.len() {
        if let (true, Some(Tok::Ident(m)), true) = (
            is_ident(out.get(k), "mod"),
            out.get(k + 1),
            is_punct(out.get(k + 2), ';'),
        ) {
            mods.push(m.clone());
        }
    }
    (out, mods)
}

struct Func {
    name: String,
    /// Its `fn`: where its signature begins.
    sig: usize,
    /// The tokens of its body, `{` and `}` included.
    body: (usize, usize),
    /// Returns a key, a prefix or a path of `&str`.
    maker: bool,
    /// In an `impl` or a `trait` block: what `x.f()` and `Type::f()` may call.
    method: bool,
}

fn functions(t: &[Tok]) -> Vec<Func> {
    // The `impl` and `trait` blocks: an item that opens one (not `-> impl Trait`), to its `{`.
    let blocks: Vec<(usize, usize)> = (0..t.len())
        .filter(|&i| {
            (is_ident(t.get(i), "impl") || is_ident(t.get(i), "trait"))
                && (i == 0
                    || matches!(t.get(i - 1), Some(Tok::Punct('}' | ';' | ']' | '{')))
                    || is_ident(t.get(i - 1), "unsafe")
                    || is_ident(t.get(i - 1), "pub"))
        })
        .filter_map(|i| {
            let open =
                (i..t.len()).find(|&k| is_punct(t.get(k), '{') || is_punct(t.get(k), ';'))?;
            is_punct(t.get(open), '{').then(|| (open, close(t, open)))
        })
        .collect();
    let mut out = Vec::new();
    for i in 0..t.len() {
        let (true, Some(Tok::Ident(name))) = (is_ident(t.get(i), "fn"), t.get(i + 1)) else {
            continue;
        };
        // The signature, up to the body's `{` (none: a declaration). Its return type runs from
        // the `->` outside any bracket to the `where` or the body.
        let mut k = i + 2;
        let mut depth = 0i32;
        let (mut arrow, mut clause) = (None, None);
        let open = loop {
            match t.get(k) {
                None => break None,
                Some(Tok::Punct(';')) if depth <= 0 => break None,
                Some(Tok::Punct('{')) if depth <= 0 => break Some(k),
                Some(Tok::Punct('(' | '[' | '<')) => depth += 1,
                Some(Tok::Punct(')' | ']')) => depth -= 1,
                Some(Tok::Punct('>')) if is_punct(t.get(k - 1), '-') => {
                    if depth == 0 && clause.is_none() {
                        arrow = Some(k + 1);
                    }
                }
                Some(Tok::Punct('>')) => depth -= 1,
                Some(Tok::Ident(w)) if w == "where" && depth == 0 => clause = Some(k),
                _ => {}
            }
            k += 1;
        };
        let Some(open) = open else { continue };
        let ret = arrow.map_or(&[][..], |a| &t[a..clause.unwrap_or(open)]);
        let names = |s: &str| ret.iter().any(|x| is_ident(Some(x), s));
        let maker =
            names("Key") || names("Prefix") || (names("str") && ret.contains(&Tok::Punct('[')));
        out.push(Func {
            name: name.clone(),
            sig: i,
            body: (open, close(t, open)),
            maker,
            method: blocks.iter().any(|&(a, b)| a < i && i < b),
        });
    }
    out
}

/// The family of a key: its keyspace, and in `platform`, `keys` and `holds` its first segment (and its
/// second in `platform/settings` and `platform/raft`); a prefix of fewer segments ends in `/`.
/// `iam` is split by whose it is (an organization's or the platform's, and what is left of one
/// deleted, under `gone`; the operator's codes for super admin accounts, under `emergency`), and the platform's by its next segment, or whole when that is not read: a
/// key of it whose first segments are not read, or are others, is the whole keyspace, which is on no
/// list.
fn family(ks: &str, segs: &[&str]) -> String {
    if ks == "iam" {
        return match segs {
            ["platform", s, ..] => format!("{ks}/platform/{s}"),
            [s @ ("orgs" | "platform"), ..] => format!("{ks}/{s}"),
            ["gone", s @ ("orgs" | "platform"), ..] => format!("{ks}/gone/{s}"),
            ["emergency", "orgs", ..] => format!("{ks}/emergency/orgs"),
            _ => ks.into(),
        };
    }
    if !["platform", "keys", "holds"].contains(&ks) {
        return ks.into();
    }
    match segs {
        [] => format!("{ks}/"),
        [s, rest @ ..] if ks == "platform" && (*s == "settings" || *s == "raft") => match rest {
            [] => format!("{ks}/{s}/"),
            [r, ..] => format!("{ks}/{s}/{r}"),
        },
        [s, ..] => format!("{ks}/{s}"),
    }
}

/// The key families named by literals in `t`.
fn literal_families(t: &[Tok]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in 0..t.len() {
        let Some(Tok::Str(ks)) = t.get(i) else {
            continue;
        };
        // The first of a call's arguments or of a tuple, or a kind's keyspace.
        let opens = i > 0 && is_punct(t.get(i - 1), '(')
            || i > 1 && is_punct(t.get(i - 1), ':') && is_ident(t.get(i - 2), "keyspace");
        if !opens || !KEYSPACES.contains(&ks.as_str()) || !is_punct(t.get(i + 1), ',') {
            continue;
        }
        let mut j = i + 2;
        if is_punct(t.get(j), '&') {
            j += 1;
        }
        let mut segs = Vec::new();
        if is_punct(t.get(j), '[') {
            j += 1;
            while let Some(Tok::Str(s)) = t.get(j) {
                segs.push(s.as_str());
                if !is_punct(t.get(j + 1), ',') {
                    break;
                }
                j += 2;
            }
        } else if is_ident(t.get(j), "segment")
            && is_punct(t.get(j + 1), ':')
            && let Some(Tok::Str(s)) = t.get(j + 2)
        {
            segs.push(s.as_str());
        }
        out.insert(family(ks, &segs));
    }
    out
}

/// A call in a function's body: its path, the name last.
fn calls(t: &[Tok]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        let Some(Tok::Ident(name)) = t.get(i) else {
            continue;
        };
        if !is_called(t, i + 1) {
            continue;
        }
        let mut path = vec![name.clone()];
        let mut k = i;
        while k >= 3 && is_punct(t.get(k - 1), ':') && is_punct(t.get(k - 2), ':') {
            let Some(Tok::Ident(seg)) = t.get(k - 3) else {
                break;
            };
            path.insert(0, seg.clone());
            k -= 3;
        }
        if k > 0 && (is_punct(t.get(k - 1), '.') || is_ident(t.get(k - 1), "fn")) {
            continue;
        }
        out.push(path);
    }
    out
}

/// The methods and associated functions called in `t` (`x.f(..)`, `x.f::<T>(..)`, `Type::f(..)`), each with
/// whether it is called on a constant of `consts` (`NETWORKS.create(..)`).
fn method_calls(t: &[Tok], consts: &BTreeMap<String, BTreeSet<String>>) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for j in 2..t.len() {
        let (Some(Tok::Ident(m)), true) = (t.get(j), is_called(t, j + 1)) else {
            continue;
        };
        if is_punct(t.get(j - 1), '.') {
            let on_const = matches!(t.get(j - 2), Some(Tok::Ident(c)) if consts.contains_key(c));
            out.push((m.clone(), on_const));
        } else if j >= 3
            && is_punct(t.get(j - 1), ':')
            && is_punct(t.get(j - 2), ':')
            && matches!(t.get(j - 3), Some(Tok::Ident(ty)) if ty.starts_with(char::is_uppercase))
        {
            out.push((m.clone(), false));
        }
    }
    out
}

/// Whether the name before `at` is called there: `(..)`, or `::<T>(..)`.
fn is_called(t: &[Tok], at: usize) -> bool {
    is_punct(t.get(at), '(')
        || (is_punct(t.get(at), ':')
            && is_punct(t.get(at + 1), ':')
            && is_punct(t.get(at + 2), '<')
            && turbofish_call(t, at + 2))
}

/// Whether the `<` at `open` closes and a `(` follows.
fn turbofish_call(t: &[Tok], open: usize) -> bool {
    let mut depth = 0;
    for k in open..t.len() {
        match &t[k] {
            Tok::Punct('<') => depth += 1,
            Tok::Punct('>') if !is_punct(t.get(k - 1), '-') => {
                depth -= 1;
                if depth == 0 {
                    return is_punct(t.get(k + 1), '(');
                }
            }
            Tok::Punct(';' | '{') => return false,
            _ => {}
        }
    }
    false
}

/// The paths a file's `use` items bring in, by the name they are known under.
fn imports(t: &[Tok]) -> BTreeMap<String, Vec<String>> {
    fn walk(
        t: &[Tok],
        mut k: usize,
        end: usize,
        base: Vec<String>,
        out: &mut BTreeMap<String, Vec<String>>,
    ) {
        let mut path = base.clone();
        while k < end {
            match &t[k] {
                Tok::Ident(w) if w == "as" => {
                    if let Some(Tok::Ident(alias)) = t.get(k + 1) {
                        out.insert(alias.clone(), path.clone());
                        path = base.clone();
                    }
                    k += 2;
                    continue;
                }
                Tok::Ident(w) => path.push(w.clone()),
                Tok::Punct('{') => {
                    let c = close(t, k);
                    walk(t, k + 1, c, path.clone(), out);
                    path = base.clone();
                    k = c + 1;
                    continue;
                }
                Tok::Punct(',') => {
                    record(&path, &base, out);
                    path = base.clone();
                }
                _ => {}
            }
            k += 1;
        }
        record(&path, &base, out);
    }
    fn record(path: &[String], base: &[String], out: &mut BTreeMap<String, Vec<String>>) {
        if path.len() <= base.len() {
            return;
        }
        let mut p = path.to_vec();
        if p.last().is_some_and(|l| l == "self") {
            p.pop();
        }
        if let Some(last) = p.last() {
            out.insert(last.clone(), p.clone());
        }
    }
    let mut out = BTreeMap::new();
    for i in 0..t.len() {
        if is_ident(t.get(i), "use") {
            // A `use` item holds no `;` but its last.
            let end = (i..t.len())
                .find(|&k| is_punct(t.get(k), ';'))
                .unwrap_or(t.len());
            walk(t, i + 1, end, Vec::new(), &mut out);
        }
    }
    out
}

/// The names a file binds to a store.
fn store_names(t: &[Tok]) -> BTreeSet<String> {
    bound_names(t, "store", &["Store"])
}

/// The names a file binds to the serving program's handle, or to either the store or the handle
/// (`&impl Kv`), or to what an API request writes with, the handle on the proof of its decision
/// (`Authorized`, `crates/apiserver/src/auth/proof.rs`).
fn seam_names(t: &[Tok]) -> BTreeSet<String> {
    bound_names(t, "seam", &["Seam", "Kv", "Authorized"])
}

/// The names a file binds to a value of one of `types`, and `default`.
fn bound_names(t: &[Tok], default: &str, types: &[&str]) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = [default.to_string()].into();
    for i in 0..t.len() {
        let Some(Tok::Ident(name)) = t.get(i) else {
            continue;
        };
        // `Extension(name): Extension<..>`, an argument of a handler.
        let i =
            i + usize::from(is_punct(t.get(i + 1), ')') && i > 0 && is_punct(t.get(i - 1), '('));
        if !is_punct(t.get(i + 1), ':')
            || is_punct(t.get(i + 2), ':')
            || (i > 0 && is_punct(t.get(i - 1), ':'))
        {
            continue;
        }
        // The type, up to a `,` outside its brackets, or a bracket it did not open, `=`, `;` or
        // `{`: a store anywhere in it (`&'a Store`, `Option<Arc<Mutex<Store>>>`,
        // `Box<torngat_store::Store>`).
        let mut depth = 0i32;
        for x in &t[i + 2..] {
            match x {
                Tok::Punct('<' | '(' | '[') => depth += 1,
                Tok::Punct('>' | ')' | ']') if depth > 0 => depth -= 1,
                Tok::Punct(',') if depth > 0 => {}
                Tok::Punct(',' | '>' | ')' | ']' | '=' | ';' | '{' | '}') => break,
                Tok::Ident(w) if types.contains(&w.as_str()) => {
                    names.insert(name.clone());
                    break;
                }
                _ => {}
            }
        }
    }
    // `let s = <a store>.clone();`
    for i in 0..t.len() {
        if !is_ident(t.get(i), "let") {
            continue;
        }
        let mut k = i + 1;
        if is_ident(t.get(k), "mut") {
            k += 1;
        }
        let (Some(Tok::Ident(x)), true) = (t.get(k), is_punct(t.get(k + 1), '=')) else {
            continue;
        };
        let end = item_end(t, k);
        let rhs = &t[k + 2..end.min(t.len())];
        let n = rhs.len();
        if n >= 6
            && is_ident(rhs.get(n - 4), "clone")
            && is_punct(rhs.get(n - 5), '.')
            && matches!(rhs.get(n - 6), Some(Tok::Ident(s)) if names.contains(s))
        {
            names.insert(x.clone());
        }
    }
    names
}

/// The calls in `t` of `methods` on a name of `names`: their token index, method and what it
/// does.
fn calls_on(
    t: &[Tok],
    names: &BTreeSet<String>,
    methods: &BTreeMap<String, Method>,
) -> Vec<(usize, String, Method)> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        if let Some(Tok::Ident(x)) = t.get(i)
            && names.contains(x)
            && is_punct(t.get(i + 1), '.')
            && let Some(Tok::Ident(m)) = t.get(i + 2)
            && (is_punct(t.get(i + 3), '(') || is_punct(t.get(i + 3), ':'))
            && let Some(&does) = methods.get(m)
            && !is_punct(t.get(i.wrapping_sub(1)), ':')
        {
            out.push((i, m.clone(), does));
        }
    }
    out
}

/// The store calls in `t`, of the store's `methods`: their token index, method and what it does.
fn store_calls(
    t: &[Tok],
    names: &BTreeSet<String>,
    methods: &BTreeMap<String, Method>,
) -> Vec<(usize, String, Method)> {
    let mut out = calls_on(t, names, methods);
    for i in 0..t.len() {
        let Some(Tok::Ident(x)) = t.get(i) else {
            continue;
        };
        if (x == "torngat_store" || x == "Store")
            && is_punct(t.get(i + 1), ':')
            && is_punct(t.get(i + 2), ':')
            && is_punct(t.get(i + 4), '(')
            && let Some(Tok::Ident(f)) = t.get(i + 3)
            && (if x == "Store" {
                f == "open"
            } else {
                f == "applied_rows" || f == "lock"
            })
        {
            // `applied_rows` reads the rows of a prefix from a stopped store's files.
            let does = Method {
                writes: false,
                keyed: f == "applied_rows",
            };
            out.push((i, f.clone(), does));
        }
    }
    out.sort_by_key(|(i, _, _)| *i);
    out
}

struct File {
    /// From the repository's root.
    path: String,
    /// `torngat_<dir>`, or `torngatd`.
    krate: String,
    /// The name a path calls the module by: its stem, its directory's for `mod.rs`, `crate` for
    /// a crate's root.
    module: String,
    toks: Vec<Tok>,
    funcs: Vec<Func>,
    imports: BTreeMap<String, Vec<String>>,
}

impl File {
    fn new(path: String, krate: String, module: String, toks: Vec<Tok>) -> File {
        let funcs = functions(&toks);
        let imports = imports(&toks);
        File {
            path,
            krate,
            module,
            toks,
            funcs,
            imports,
        }
    }
}

/// One function, as the scan sees it.
#[derive(Default)]
struct Seen {
    methods: BTreeSet<String>,
    families: BTreeSet<String>,
    writes: bool,
    /// Calls a method of the store that touches keys.
    keyed: bool,
    /// What [`Site`] says of it.
    direct: bool,
    names_store: bool,
    unbuilt: BTreeSet<String>,
    maker: bool,
    callees: Vec<(usize, usize)>,
}

/// A site: a function that calls the store or names a key (not a key-making function alone).
#[derive(Default)]
struct Site {
    methods: BTreeSet<String>,
    families: BTreeSet<String>,
    writes: bool,
    /// Calls a method of the store that touches keys.
    keyed: bool,
    /// Calls a method of the store itself, not through a handle.
    direct: bool,
    /// Names a store: the type `Store`, or a name the file binds to one (`store`, a field of that
    /// name, a parameter), in its signature or its body, but as a method's name (`x.store(..)`).
    names_store: bool,
    /// The operations it hands the store to through `Seam::unbuilt_operation` (`Unbuilt::<op>`).
    unbuilt: BTreeSet<String>,
}

struct Scan {
    /// (file, function) -> what it does.
    sites: BTreeMap<(String, String), Site>,
    files: usize,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every production file of every crate but the store, by its module tree.
fn read_files(root: &Path) -> Vec<File> {
    let mut out = Vec::new();
    let mut crates: Vec<_> = std::fs::read_dir(root.join("crates"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    crates.sort();
    for dir in crates {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        if name == "store" {
            continue;
        }
        let krate = if name == "torngatd" {
            name.clone()
        } else {
            format!("torngat_{}", name.replace('-', "_"))
        };
        // The roots: the library and the main binary (one crate for paths), and each other
        // binary (`src/bin/x.rs`, `src/bin/x/main.rs`), a crate of its own. (file, crate, root)
        let mut todo: Vec<(PathBuf, String, bool)> = ["src/lib.rs", "src/main.rs"]
            .iter()
            .map(|r| (dir.join(r), krate.clone(), true))
            .filter(|(p, _, _)| p.exists())
            .collect();
        if let Ok(bins) = std::fs::read_dir(dir.join("src/bin")) {
            for e in bins {
                let p = e.unwrap().path();
                let file = if p.is_dir() {
                    p.join("main.rs")
                } else {
                    p.clone()
                };
                let bin = p.file_stem().unwrap().to_string_lossy().into_owned();
                if file.extension().is_some_and(|x| x == "rs") && file.exists() {
                    todo.push((file, format!("{krate}/bin/{bin}"), true));
                }
            }
        }
        while let Some((p, krate, is_root)) = todo.pop() {
            let src = std::fs::read_to_string(&p).unwrap();
            let (toks, mods) = strip_tests(&lex(&src));
            let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
            let here = p.parent().unwrap();
            // Where its `mod x;` files are: beside it for a crate's root (`src/bin/x.rs` too) or a
            // `mod.rs`, else in the directory of its name.
            let base = if is_root || stem == "mod" {
                here.to_path_buf()
            } else {
                here.join(&stem)
            };
            for m in mods {
                let file = base.join(format!("{m}.rs"));
                let modrs = base.join(&m).join("mod.rs");
                let found = [file, modrs].into_iter().find(|f| f.exists());
                let found =
                    found.unwrap_or_else(|| panic!("{}: `mod {m};` has no file", p.display()));
                todo.push((found, krate.clone(), false));
            }
            let module = if is_root {
                "crate".to_string()
            } else if stem == "mod" {
                here.file_name().unwrap().to_string_lossy().into_owned()
            } else {
                stem
            };
            let path = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            out.push(File::new(path, krate, module, toks));
        }
    }
    out
}

/// The functions a call of `path` from file `from` may be: by its module path and the file's
/// `use` items. A call through a method or a type (`x.f()`, `T::f()`) is not followed.
///
/// A function that a crate's root only re-exports is followed for the agent's alone, whose
/// functions are in modules that the root re-exports them from. For every crate, the scan finds
/// more than [`the_key_prefixes_of_each_side_are_pinned`] pins: a change of the pins and of
/// [`KEYLESS`], and one of its own.
fn resolve(files: &[File], from: usize, path: &[String]) -> Vec<(usize, usize)> {
    let f = &files[from];
    let mut p: Vec<String> = path.to_vec();
    if let Some(full) = f.imports.get(&p[0]) {
        let mut q = full.clone();
        q.extend(p.drain(1..));
        p = q;
    } else if p.len() == 1 {
        // A bare call: this file's own function.
        return f
            .funcs
            .iter()
            .enumerate()
            .filter(|(_, g)| g.name == p[0])
            .map(|(k, _)| (from, k))
            .collect();
    }
    if p[0].starts_with(|c: char| c.is_uppercase()) || p.len() < 2 {
        return Vec::new();
    }
    let (krate, rest): (&str, &[String]) = match p[0].as_str() {
        "crate" | "super" => (&f.krate, &p[1..]),
        "self" | "Self" => return Vec::new(),
        c if c.starts_with("torngat_") || c == "torngatd" => (c, &p[1..]),
        _ => (&f.krate, &p[..]),
    };
    let name = &p[p.len() - 1];
    let module = if rest.len() >= 2 {
        rest[rest.len() - 2].as_str()
    } else {
        "crate"
    };
    if module.starts_with(|c: char| c.is_uppercase()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, g) in files.iter().enumerate() {
        if g.krate != krate || g.module != module {
            continue;
        }
        for (k, h) in g.funcs.iter().enumerate() {
            if &h.name == name {
                out.push((i, k));
            }
        }
    }
    if out.is_empty() && krate == "torngat_agent" && module == "crate" {
        // The root's `use` of the name, unless it is the very call that led here.
        for (i, g) in files.iter().enumerate() {
            if g.krate == krate
                && g.module == "crate"
                && let Some(full) = g.imports.get(name)
                && full.len() > 1
                && (i, full) != (from, &p)
            {
                return resolve(files, i, full);
            }
        }
    }
    out
}

fn scan() -> Scan {
    let files = read_files(&root());
    let read = |p: &str| std::fs::read_to_string(root().join(p)).unwrap();
    let methods = store_methods(&read("crates/store/src/lib.rs"));
    let seam = seam_methods(&read("crates/seam/src/lib.rs"));
    Scan {
        sites: analyze(&files, &methods, &seam),
        files: files.len(),
    }
}

/// Whether the tokens `t` name a store: the type, or a name of `names` but as a method's name.
fn names_store(t: &[Tok], names: &BTreeSet<String>) -> bool {
    (0..t.len()).any(|i| match &t[i] {
        Tok::Ident(w) if w == "Store" => true,
        Tok::Ident(w) => {
            names.contains(w)
                && !(is_punct(t.get(i + 1), '(') && is_punct(t.get(i.wrapping_sub(1)), '.'))
        }
        _ => false,
    })
}

/// The operations `t` hands the store to: the `<op>` of each `unbuilt_operation(Unbuilt::<op>)`
/// (an empty name for a call not written that way).
fn unbuilt_in(t: &[Tok]) -> BTreeSet<String> {
    (0..t.len())
        .filter(|&i| {
            is_ident(t.get(i), "unbuilt_operation")
                && is_punct(t.get(i + 1), '(')
                && is_punct(t.get(i.wrapping_sub(1)), '.')
        })
        .map(|i| match (t.get(i + 2), t.get(i + 5)) {
            (Some(Tok::Ident(u)), Some(Tok::Ident(op))) if u == "Unbuilt" => op.clone(),
            _ => String::new(),
        })
        .collect()
}

/// The functions that read a page of the prefix they are given ((file, function)), and the associated
/// one that does: a call of one touches keys as a store call does, so its caller names them or is in
/// [`KEYLESS`].
const PAGE_READS: &[(&str, &str)] = &[
    ("crates/apiserver/src/pages.rs", "rows"),
    ("crates/apiserver/src/pages.rs", "picked"),
    ("crates/apiserver/src/handlers.rs", "page"),
    ("crates/apiserver/src/handlers.rs", "list"),
    ("crates/apiserver/src/suspensions.rs", "page"),
];
const FOUND_READ: [&str; 2] = ["Found", "read"];

/// The sites of `files`, the store having `methods` and the serving program's handle `seam`.
fn analyze(
    files: &[File],
    methods: &BTreeMap<String, Method>,
    seam: &BTreeMap<String, Method>,
) -> BTreeMap<(String, String), Site> {
    // Constants that name a key.
    let mut consts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in files {
        let t = &f.toks;
        for i in 0..t.len() {
            if let (true, Some(Tok::Ident(n))) = (is_ident(t.get(i), "const"), t.get(i + 1)) {
                let fams = literal_families(&t[i..item_end(t, i)]);
                if !fams.is_empty() {
                    consts.entry(n.clone()).or_default().extend(fams);
                }
            }
        }
    }
    // The functions of each crate's `impl` and `trait` blocks, by (crate, name): what a method or
    // an associated function may call.
    let mut by_name: BTreeMap<(&str, &str), Vec<(usize, usize)>> = BTreeMap::new();
    for (gi, h) in files.iter().enumerate() {
        for (k, func) in h.funcs.iter().enumerate().filter(|(_, g)| g.method) {
            by_name
                .entry((h.krate.as_str(), func.name.as_str()))
                .or_default()
                .push((gi, k));
        }
    }
    // Each function: its store calls, the keys it names, what it calls.
    let mut seen: Vec<Vec<Seen>> = Vec::new();
    for (fi, f) in files.iter().enumerate() {
        let names = store_names(&f.toks);
        // A name bound to a store calls it directly, also where it is bound to a handle too.
        let handles: BTreeSet<String> = seam_names(&f.toks).difference(&names).cloned().collect();
        let found = store_calls(&f.toks, &names, methods)
            .into_iter()
            .map(|(at, m, does)| (at, m, does, true))
            .chain(
                calls_on(&f.toks, &handles, seam)
                    .into_iter()
                    .map(|(at, m, does)| (at, m, does, false)),
            );
        let mut per: Vec<Seen> = f
            .funcs
            .iter()
            .map(|g| {
                let body = &f.toks[g.body.0..g.body.1];
                let mut families = literal_families(body);
                for x in body {
                    if let Tok::Ident(n) = x
                        && let Some(c) = consts.get(n)
                    {
                        families.extend(c.iter().cloned());
                    }
                }
                let mut callees: Vec<_> = calls(body)
                    .iter()
                    .flat_map(|p| resolve(files, fi, p))
                    .collect();
                // A method or an associated function, by its name among those of the crate's
                // `impl` and `trait` blocks: every one of that name for a method of a constant
                // that names a key (`NETWORKS.create(..)`), the key-making ones for any other
                // (`x.node_key()`, `Kind::key(..)`).
                for (m, on_const) in method_calls(body, &consts) {
                    let named = by_name.get(&(f.krate.as_str(), m.as_str()));
                    callees.extend(
                        named
                            .into_iter()
                            .flatten()
                            .filter(|&&(gi, k)| on_const || files[gi].funcs[k].maker),
                    );
                }
                // The reads of a page for a caller that gives the prefix: calls that touch keys.
                let mut pages: BTreeSet<String> = callees
                    .iter()
                    .map(|&(gi, k)| (files[gi].path.as_str(), files[gi].funcs[k].name.as_str()))
                    .filter(|at| PAGE_READS.contains(at))
                    .map(|(_, name)| name.to_owned())
                    .collect();
                if calls(body)
                    .iter()
                    .any(|p| p.ends_with(&FOUND_READ.map(str::to_owned)))
                {
                    pages.insert(FOUND_READ.join("::"));
                }
                Seen {
                    families,
                    keyed: !pages.is_empty(),
                    methods: pages,
                    maker: g.maker,
                    callees,
                    names_store: names_store(&f.toks[g.sig..g.body.1], &names),
                    unbuilt: unbuilt_in(body),
                    ..Seen::default()
                }
            })
            .collect();
        for (at, method, does, direct) in found {
            // The innermost function around the call.
            let inner = f
                .funcs
                .iter()
                .enumerate()
                .filter(|(_, g)| g.body.0 < at && at < g.body.1)
                .min_by_key(|(_, g)| g.body.1 - g.body.0);
            if let Some((k, _)) = inner {
                per[k].writes |= does.writes;
                per[k].keyed |= does.keyed;
                per[k].direct |= direct;
                per[k].methods.insert(method);
            } else {
                panic!("{}: a store call outside any function", f.path);
            }
        }
        seen.push(per);
    }
    // Keys of the key-making functions called, and writes of the functions called.
    loop {
        let mut changed = false;
        for fi in 0..seen.len() {
            for k in 0..seen[fi].len() {
                for n in 0..seen[fi][k].callees.len() {
                    let (cf, ck) = seen[fi][k].callees[n];
                    let (c, me) = (&seen[cf][ck], &seen[fi][k]);
                    let writes = c.writes && !me.writes;
                    let families = (c.maker && !c.families.is_subset(&me.families))
                        .then(|| c.families.clone());
                    let me = &mut seen[fi][k];
                    if writes {
                        me.writes = true;
                        changed = true;
                    }
                    if let Some(f) = families {
                        me.families.extend(f);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut sites: BTreeMap<(String, String), Site> = BTreeMap::new();
    for (fi, f) in files.iter().enumerate() {
        for (k, g) in f.funcs.iter().enumerate() {
            let s = &seen[fi][k];
            let site = !s.methods.is_empty() || (!s.families.is_empty() && !s.maker);
            if site {
                let e = sites.entry((f.path.clone(), g.name.clone())).or_default();
                e.methods.extend(s.methods.iter().cloned());
                e.families.extend(s.families.iter().cloned());
                e.writes |= s.writes;
                e.keyed |= s.keyed;
                e.direct |= s.direct;
                e.names_store |= s.names_store;
                e.unbuilt.extend(s.unbuilt.iter().cloned());
            }
        }
    }
    sites
}

static SCAN: LazyLock<Scan> = LazyLock::new(scan);

/// The sides of a site, from [`FUNCTIONS`] or else the longest path of [`SIDES`].
fn sides_of(file: &str, func: &str) -> Option<&'static [Side]> {
    listed(file, func).or_else(|| path_of(file).map(|(_, s)| *s))
}

/// The sides [`FUNCTIONS`] gives a function.
fn listed(file: &str, func: &str) -> Option<&'static [Side]> {
    FUNCTIONS
        .iter()
        .find(|(f, g, _)| *f == file && *g == func)
        .map(|(_, _, s)| *s)
}

/// The entry of [`SIDES`] that decides a file: its longest path that matches.
fn path_of(file: &str) -> Option<&'static (&'static str, &'static [Side])> {
    SIDES
        .iter()
        .filter(|(p, _)| file.starts_with(p))
        .max_by_key(|(p, _)| p.len())
}

fn show(sites: &[(&String, &String, &Site)]) -> String {
    sites
        .iter()
        .map(|(f, g, s)| {
            format!(
                "\n    (\"{f}\", \"{g}\", &[..]),  // {} {:?} {:?}",
                if s.writes { "writes" } else { "reads" },
                s.methods,
                s.families
            )
        })
        .collect()
}

/// S2-1 (spec-144-step2, test 3): every function outside `crates/store` that calls the store or
/// names a store key has a side: the program that makes the call once the controller is split.
/// One in a new file that no path covers, or in a file without a path, fails until it is given
/// one; an entry
/// whose function or path is gone fails too, so that the map stays the code's.
#[test]
fn every_store_call_site_has_a_side() {
    let scan = &*SCAN;
    assert!(scan.files > 100, "the scan read {} files", scan.files);
    let unsided: Vec<_> = scan
        .sites
        .iter()
        .filter(|((f, g), _)| sides_of(f, g).is_none())
        .map(|((f, g), s)| (f, g, s))
        .collect();
    assert!(
        unsided.is_empty(),
        "a store call or key with no side; give it one in FUNCTIONS or SIDES:{}",
        show(&unsided)
    );
    let gone: Vec<_> = FUNCTIONS
        .iter()
        .filter(|(f, g, _)| {
            !scan
                .sites
                .contains_key(&((*f).to_string(), (*g).to_string()))
        })
        .collect();
    assert!(
        gone.is_empty(),
        "listed in FUNCTIONS, no longer a site: {gone:?}"
    );
    let unused: Vec<_> = SIDES
        .iter()
        .filter(|(p, _)| {
            !scan
                .sites
                .keys()
                .any(|(f, g)| listed(f, g).is_none() && path_of(f).is_some_and(|(q, _)| q == p))
        })
        .collect();
    assert!(
        unused.is_empty(),
        "a path of SIDES that decides no site: {unused:?}"
    );
    let all = SIDES
        .iter()
        .map(|(_, s)| s)
        .chain(FUNCTIONS.iter().map(|(_, _, s)| s));
    assert!(all.clone().all(|s| !s.is_empty()), "an entry with no side");
    for side in all.flat_map(|s| s.iter()) {
        if let Op(name) = side {
            assert!(OPERATIONS.contains(name), "{name} is not a named operation");
        }
    }
}

/// Functions that make a write and leave it to their caller to send: what they name is written, though
/// they write nothing themselves: (file, function).
const MADE_FOR_THE_CALLER: &[(&str, &str)] = &[("crates/controller/src/ops.rs", "finish")];

/// The families a side reads (every key its functions name) and writes (those of its functions
/// that write, or make a write for their caller: [`MADE_FOR_THE_CALLER`]).
fn families(side: Side) -> (Vec<String>, Vec<String>) {
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    for ((f, g), s) in &SCAN.sites {
        if sides_of(f, g).is_some_and(|sides| sides.contains(&side)) {
            reads.extend(s.families.iter().cloned());
            if s.writes || MADE_FOR_THE_CALLER.contains(&(f.as_str(), g.as_str())) {
                writes.extend(s.families.iter().cloned());
            }
        }
    }
    (reads.into_iter().collect(), writes.into_iter().collect())
}

/// S2-1: the key prefixes the serving program, the API's and the scheduling program read and write
/// today, as the scan finds them (docs/ARCHITECTURE.md, "The controller's three programs", for each list and
/// how it differs from the lists the seam will enforce). A change of what a side touches fails
/// here, so that it is seen in review and the seam's lists follow.
#[test]
fn the_key_prefixes_of_each_side_are_pinned() {
    let (serving_reads, serving_writes) = families(Serving);
    let (api_reads, api_writes) = families(Api);
    let (scheduling_reads, scheduling_writes) = families(Scheduling);
    let found = [
        ("SERVING_READS", serving_reads, SERVING_READS),
        ("SERVING_WRITES", serving_writes, SERVING_WRITES),
        ("API_READS", api_reads, API_READS),
        ("API_WRITES", api_writes, API_WRITES),
        ("SCHEDULING_READS", scheduling_reads, SCHEDULING_READS),
        ("SCHEDULING_WRITES", scheduling_writes, SCHEDULING_WRITES),
    ];
    let mut differ: String = found
        .iter()
        .filter(|(_, now, pinned)| now != pinned)
        .map(|(n, now, _)| format!("\n{n}: {now:?}"))
        .collect();
    // A call that touches keys the lists cannot see: listed with its reason, or a failure.
    let keyless: Vec<_> = SCAN
        .sites
        .iter()
        .filter(|((f, g), s)| {
            s.keyed
                && s.families.is_empty()
                && sides_of(f, g).is_some_and(|x| is_served(x) || x.contains(&Scheduling))
        })
        .map(|((f, g), s)| (f, g, s))
        .collect();
    let unlisted: Vec<_> = keyless
        .iter()
        .filter(|(f, g, _)| !KEYLESS.iter().any(|(kf, kg, _)| kf == f && kg == g))
        .copied()
        .collect();
    if !unlisted.is_empty() {
        differ += &format!(
            "\na store call with no key it names; list it in KEYLESS with where its keys come \
             from:{}",
            show(&unlisted)
        );
    }
    let stale: Vec<_> = KEYLESS
        .iter()
        .filter(|(kf, kg, _)| !keyless.iter().any(|(f, g, _)| kf == f && kg == g))
        .collect();
    if !stale.is_empty() {
        differ += &format!("\nlisted in KEYLESS, no longer a keyless call: {stale:?}");
    }
    assert!(differ.is_empty(), "the lists the scan finds now:{differ}");
}

/// #557: one function writes the platform's state key, so that no write of who may do what on the
/// platform puts it but on the condition that it is as it was read. The scan lists too what deletes
/// under a key it could not read: a recovery's, which deletes sessions and their counts alone, of the
/// copy that nothing serves from yet (`a_recovery_drops_every_session_and_nothing_beside_them`).
#[test]
fn one_place_writes_the_platform_s_state() {
    let writes = SCAN.sites.iter().filter(|(_, s)| {
        // Or a key that the scan could not read, which may be this one.
        let may_be = ["iam/platform/state", "iam/platform", "iam"];
        s.writes && s.families.iter().any(|f| may_be.contains(&f.as_str()))
    });
    let found: Vec<_> = writes.map(|((f, g), _)| (f.as_str(), g.as_str())).collect();
    let known = [
        ("crates/apiserver/src/platform/state.rs", "write"),
        ("crates/torngatd/src/recover.rs", "drop_sessions"),
    ];
    assert_eq!(found, known);
}

/// The uses of `Seam::unbuilt_operation` (#144 S2-2, owner's decision Q331 a): (file, function,
/// the operation it handed the store to, the pull request of step 2 that built it and removed the
/// use). Empty since S2-3c built the last three, `Members.*`, `AdminKeys.Replace` and
/// `Level.Hold`, and removed the accessor; kept, with its test, so that it cannot come back
/// unlisted.
const UNBUILT: &[(&str, &str, &str, &str)] = &[];

/// Keys a function of the API that writes names only in a condition of its transaction, never in
/// an operation: (file, function, family). The scan counts every key of a function that writes as
/// written ([`API_WRITES`] shows them); the handle checks a condition against the read list,
/// so `the_serving_side_s_keys_are_on_the_seam_s_lists` holds these to that list instead.
const CONDITION_ONLY: &[(&str, &str, &str)] = &[
    // A token bound to a name, made only while the name has no identity (#181, Q185 a).
    (
        "crates/apiserver/src/platform/join_tokens.rs",
        "create_bound",
        "platform/nodeidentities",
    ),
    // A registration, made only while the name has no identity.
    (
        "crates/apiserver/src/platform/registrations.rs",
        "create_node_registration",
        "platform/nodeidentities",
    ),
];

/// The pull request that builds each operation of `torngat_seam::Unbuilt`: none left since
/// S2-3c (#144).
const BUILT_BY: &[(&str, &str)] = &[];

/// S2-2 (spec-144-step2 5.3, test 2's ground): no function of the serving side or the API calls a method of
/// the store itself or names a store (the type, a field or a binding of one): it reaches the
/// store through its handle, `torngat_seam::Seam`, whose every call is checked against its lists
/// (since S2-3c there is no accessor for an operation not built yet). Functions shared with another
/// side count (they take `&impl Kv`).
#[test]
fn the_serving_side_calls_no_store_but_through_the_seam() {
    let serving = serving_sites();
    let direct = reaching_the_store(&serving);
    assert!(
        direct.is_empty(),
        "serving functions that reach the store itself:{}",
        direct.concat()
    );
    // The scan sees the handle's calls: the serving side reads and writes through it.
    let through = |w: bool| {
        serving
            .iter()
            .any(|(_, s)| !s.methods.is_empty() && s.writes == w)
    };
    assert!(
        through(true) && through(false),
        "no call through the handle seen"
    );
    // And a direct call or a store named in a serving function.
    let files = [file(
        "crates/x/src/lib.rs",
        "torngat_x",
        "crate",
        "fn a(st: &S) { st.store.get(&k); } fn b(seam: &Seam) { seam.get(&k); }
         fn c(s: &Ctl) { f(&s.ctl.store); } fn d(x: &A) { x.store(true, o); }
         fn e(kv: &impl Kv) { kv.put(k, v, p); }
         fn f(Extension(by): Extension<Authorized>) { by.put(k, v, p); }",
    )];
    let m: BTreeMap<String, Method> = [
        ("get".into(), Method::default()),
        (
            "put".into(),
            Method {
                writes: true,
                keyed: true,
            },
        ),
    ]
    .into();
    let sites = analyze(&files, &m, &m);
    let at = |g: &str| {
        let s = sites.get(&("crates/x/src/lib.rs".into(), g.to_string()));
        s.map(|s| (s.direct, s.names_store, s.writes))
    };
    assert_eq!(at("a"), Some((true, true, false)));
    assert_eq!(at("b"), Some((false, false, false)));
    assert_eq!(at("e"), Some((false, false, true)));
    assert_eq!(at("f"), Some((false, false, true)));
    // Not sites (no call of a method of either, no key): seen by the source's other tests.
    assert_eq!((at("c"), at("d")), (None, None));
    let t = lex(
        "fn c(s: &Ctl) { f(&s.ctl.store); } fn d(x: &A) { x.store(true, o); }
         fn g(s: Option<&torngat_store::Store>) {}",
    );
    let names = store_names(&t);
    let named: Vec<_> = functions(&t)
        .iter()
        .map(|g| names_store(&t[g.sig..g.body.1], &names))
        .collect();
    assert_eq!(named, [true, false, true]);
}

/// Whether the serving program or a program of the API runs a function of `sides`: what each of them
/// reaches goes through its handle.
fn is_served(sides: &[Side]) -> bool {
    sides.contains(&Serving) || sides.contains(&Api)
}

/// The sites of the serving program and of the programs of the API ([`is_served`]).
fn serving_sites() -> Vec<(&'static (String, String), &'static Site)> {
    SCAN.sites
        .iter()
        .filter(|((f, g), _)| sides_of(f, g).is_some_and(is_served))
        .collect()
}

/// Of `serving`, the functions that call the store itself or name a store, each said.
fn reaching_the_store(serving: &[(&(String, String), &Site)]) -> Vec<String> {
    serving
        .iter()
        .filter(|(_, s)| s.direct || s.names_store)
        .map(|((f, g), s)| {
            format!(
                "\n    {f} {g}: {}{}",
                if s.direct { "calls the store " } else { "" },
                if s.names_store { "names a store" } else { "" }
            )
        })
        .collect()
}

/// Files of the serving side that make no store call, so that [`SIDES`] cannot list them (each
/// of its paths must decide a site): the names scan of
/// `the_serving_program_names_no_key_and_no_store_file` reads them beside the paths of [`SIDES`]
/// with the serving side. Each must exist and have no path of [`SIDES`] of its own.
const SERVING_FILES_WITHOUT_SITES: &[&str] = &[
    // The serving code's own value (#144 S2-6a): what the control service and the clean-up of
    // uploads are given, in place of the controller.
    "crates/controller/src/serving.rs",
    // The serving program's start (#144 S2-6e).
    "crates/torngatd/src/serve.rs",
    // What the operators' program shares with the customers' (#571) and, on a member without the
    // services, its API's certificate (#144 S2-6e).
    "crates/torngatd/src/api_program.rs",
    "crates/torngatd/src/standby_api.rs",
];

/// The addresses in the API of a service account's keys, whose part `keys` is no directory (owner's
/// decision Q742 a: these texts and no other).
const KEYS_OF_AN_ACCOUNT: &[&str] = &[
    "/v1/orgs/{org}/serviceAccounts/{account}/keys",
    "/v1/orgs/{org}/serviceAccounts/{account}/keys/{key}",
];

/// The words of `t` (code without comments and tests) that name a key, a holder of a key or of the
/// store, the CA, or the store's or the keys' files: `torngat_keys`, `PlatformKey`, `platform_key`;
/// the CA's forms (`Ca`, a field or binding `ca` but the module path `torngat_pki::ca::` of the
/// CSR's helpers, the module `controller_keys::` but a field of that name, a `sign_` method); the
/// holders
/// `OwnNode`, `Secrets` and the type `Controller` (not a variant: `MemberKind::Controller`,
/// `Role::Controller` are not it, `crate::Controller` and `torngat_controller::Controller` are);
/// the module of the key files and its names (`key_files`, `PLATFORM_KEY`, `PKI_DIR`); and, in
/// each `/`-separated part of a literal, the files and directories `ca.key`, `platform.key`,
/// `pki`, `keys`, `store`, and any other part that ends in `.key` (said as `.key`) but the serving
/// program's own server keys, `controller.key`, `api.key` and `platform-api.key` (#571; owner's
/// decision Q364 c: the key is the serving program's, the controller program signs its CSR;
/// spec-144-step2 8.2). A literal that is one of [`KEYS_OF_AN_ACCOUNT`], whole, names none.
fn names_a_key_or_a_store_file(t: &[Tok]) -> BTreeSet<&'static str> {
    const WORDS: &[&str] = &[
        "torngat_keys",
        "PlatformKey",
        "platform_key",
        "Ca",
        "OwnNode",
        "Secrets",
        "key_files",
        "PLATFORM_KEY",
        "PKI_DIR",
    ];
    const FILES: &[&str] = &["ca.key", "platform.key", "pki", "keys", "store"];
    const OWN_KEYS: &[&str] = &["controller.key", "api.key", "platform-api.key"];
    let mut out = BTreeSet::new();
    for (i, x) in t.iter().enumerate() {
        match x {
            Tok::Ident(w) => {
                let path_next = is_punct(t.get(i + 1), ':') && is_punct(t.get(i + 2), ':');
                if let Some(found) = WORDS.iter().find(|k| **k == w.as_str()) {
                    out.insert(*found);
                } else if w == "ca" && !path_next {
                    out.insert("ca");
                } else if w == "controller_keys" && path_next {
                    out.insert("controller_keys");
                } else if w.starts_with("sign_") {
                    out.insert("sign_");
                } else if w == "Controller" {
                    // After `<x>::`: the type only under a crate's path.
                    let path = is_punct(t.get(i.wrapping_sub(1)), ':')
                        && is_punct(t.get(i.wrapping_sub(2)), ':');
                    let krate = matches!(t.get(i.wrapping_sub(3)),
                        Some(Tok::Ident(p)) if p == "crate" || p == "torngat_controller");
                    if !path || krate {
                        out.insert("Controller");
                    }
                }
            }
            Tok::Str(v) if KEYS_OF_AN_ACCOUNT.contains(&v.as_str()) => {}
            Tok::Str(v) => {
                for part in v.split('/') {
                    if let Some(found) = FILES.iter().find(|k| **k == part) {
                        out.insert(*found);
                    } else if part.ends_with(".key") && !OWN_KEYS.contains(&part) {
                        out.insert(".key");
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// #144 S2-3c (spec-144-step2 10.1, test 1): the serving program names no key and no store file.
/// (1) No function of the serving side calls the store itself or names a store: the scan of
/// `the_serving_side_calls_no_store_but_through_the_seam`, with no accessor left to pass through.
/// (2) The accessor of the operations not built yet is gone: `unbuilt_operation` and `Unbuilt`
/// are named in no production file under `crates/`, and no `pub fn` of `impl Seam` answers a
/// `Store` or Raft. (3) The serving files (the paths of [`SIDES`] with the serving side), without
/// their comments and tests, name no key, key holder, CA or store file
/// ([`names_a_key_or_a_store_file`]), none excepted since S2-6e. A source check: a key reached
/// under another name would pass it; the handle's checks at run time are the boundary.
#[test]
fn the_serving_program_names_no_key_and_no_store_file() {
    let direct = reaching_the_store(&serving_sites());
    assert!(
        direct.is_empty(),
        "serving functions that reach the store itself:{}",
        direct.concat()
    );
    let files = read_files(&root());
    let accessor: Vec<_> = files
        .iter()
        .filter(|f| {
            f.toks
                .iter()
                .any(|x| is_ident(Some(x), "unbuilt_operation") || is_ident(Some(x), "Unbuilt"))
        })
        .map(|f| f.path.as_str())
        .collect();
    assert!(accessor.is_empty(), "the accessor is named in {accessor:?}");
    let seam = std::fs::read_to_string(root().join("crates/seam/src/lib.rs")).unwrap();
    let gives = seam_returns(&seam);
    assert!(
        gives.len() > 20,
        "the scan read {} methods of Seam",
        gives.len()
    );
    let store: Vec<_> = gives
        .iter()
        .filter(|(_, ret)| ret.iter().any(|w| w == "Store" || w.contains("Raft")))
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        store.is_empty(),
        "methods of Seam that give the store or Raft: {store:?}"
    );
    // (3)
    for f in SERVING_FILES_WITHOUT_SITES {
        assert!(root().join(f).is_file(), "{f} is not a file");
        assert!(
            path_of(f).is_none(),
            "{f} has a path of SIDES: list it there only"
        );
        assert!(
            files.iter().any(|x| x.path == *f),
            "{f} is not among the files read"
        );
    }
    let serving = |p: &str| {
        SERVING_FILES_WITHOUT_SITES.contains(&p) || path_of(p).is_some_and(|(_, s)| is_served(s))
    };
    let found: BTreeSet<(String, &str)> = files
        .iter()
        .filter(|f| serving(&f.path))
        .flat_map(|f| {
            names_a_key_or_a_store_file(&f.toks)
                .into_iter()
                .map(|w| (f.path.clone(), w))
        })
        .collect();
    assert!(
        found.is_empty(),
        "serving files that name a key, a key holder or a store file: {found:?}"
    );
    // The matcher itself: each form is seen, and only as itself.
    let seen = names_a_key_or_a_store_file(&lex(
        "use torngat_keys::Secret; Arc<PlatformKey>; self.platform_key; let a: &Ca = x; \
         let C { ca, s } = c; crate::controller_keys::send(); k.sign_peer(p); ctl: OwnNode; \
         use crate::{Controller, x}; torngat_controller::Controller::new(); \
         d.join(\"ca.key\"); d.join(\"platform.key\"); d.join(\"pki\"); d.join(\"keys\"); \
         d.join(\"store\"); s: Secrets; d.join(torngat_controller::key_files::PLATFORM_KEY); \
         d.join(PKI_DIR); d.join(\"node/other.key\")",
    ));
    let all: BTreeSet<&str> = [
        "torngat_keys",
        "PlatformKey",
        "platform_key",
        "Ca",
        "ca",
        "controller_keys",
        "sign_",
        "OwnNode",
        "Controller",
        "Secrets",
        "key_files",
        "PLATFORM_KEY",
        "PKI_DIR",
        "ca.key",
        "platform.key",
        "pki",
        "keys",
        "store",
        ".key",
    ]
    .into();
    assert_eq!(seen, all);
    // A path in one literal: each of its parts.
    for (path, parts) in [
        ("keys/platform.key", &["keys", "platform.key"][..]),
        ("pki/ca.key", &["pki", "ca.key"][..]),
        ("/var/lib/torngat/store/x", &["store"][..]),
    ] {
        let seen = names_a_key_or_a_store_file(&lex(&format!("d.join(\"{path}\")")));
        assert_eq!(seen, parts.iter().copied().collect(), "{path}");
    }
    // The addresses of a service account's keys pass as they are; `keys` in any other text does not.
    let in_routes = |path: &str| names_a_key_or_a_store_file(&lex(&format!("f(\"{path}\")")));
    for path in KEYS_OF_AN_ACCOUNT {
        assert!(in_routes(path).is_empty(), "{path}");
    }
    for path in [
        "keys",
        "/keys",
        "/var/lib/torngat/keys",
        "/v1/orgs/{org}/keys",
        "/v1/orgs/{org}/serviceAccounts/keys",
        "/v1/orgs/{org}/serviceAccounts/{account}/keys/",
        "/v1/orgs/{org}/serviceAccounts/{account}/keys/x",
        "/v1/orgs/{org}/serviceAccounts/{account}/keys/{key}/x",
        "/v1/orgs/acme/serviceAccounts/{account}/keys",
        "/x/v1/orgs/{org}/serviceAccounts/{account}/keys",
        "v1/orgs/{org}/serviceAccounts/{account}/keys",
        "/v1/orgs/{org}/projects/{project}/serviceAccounts/{account}/keys",
        "/v1/orgs/{org}/serviceaccounts/{account}/keys",
    ] {
        assert_eq!(in_routes(path), ["keys"].into(), "{path}");
    }
    let hidden = in_routes("/v1/orgs/{org}/serviceAccounts/{account}/keys/ca.key");
    assert_eq!(hidden, ["ca.key", "keys"].into());
    assert!(
        names_a_key_or_a_store_file(&lex(
            "MemberKind::Controller; Role::Controller; CaError; cab; resign(x); my_platform_key; \
             x.store(); \"the store\"; \"cakey\"; storage; torngat_pki::ca::node_key(); \
             S { controller_keys: None }; d.join(\"api.key\"); d.join(\"tls/controller.key\")"
        ))
        .is_empty()
    );
    // And the check of what a method of Seam gives.
    let r = seam_returns(
        "pub struct Seam; impl Seam { pub fn a(&self) -> &Store { x } \
         pub async fn b(&self) -> Result<u64, E> { y } fn c(&self) -> Raft { z } \
         pub fn d(&self) -> openraft::Raft<T> where T: X { w } }",
    );
    let names: Vec<_> = r.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["a", "b", "d"]);
    assert!(r[0].1.contains(&"Store".to_string()) && r[2].1.contains(&"Raft".to_string()));
}

/// The `pub` functions of `impl Seam` in `src` (outside test code), each with the words of its
/// return type (none for a function that returns nothing).
fn seam_returns(src: &str) -> Vec<(String, Vec<String>)> {
    signatures_of(src, "Seam")
        .into_iter()
        .map(|(name, sig)| {
            let arrow = (0..sig.len())
                .find(|&j| is_punct(sig.get(j), '-') && is_punct(sig.get(j + 1), '>'));
            let ret = arrow.map_or_else(Vec::new, |a| {
                sig[a + 2..]
                    .iter()
                    .take_while(|x| !is_ident(Some(x), "where"))
                    .filter_map(|x| match x {
                        Tok::Ident(w) => Some(w.clone()),
                        _ => None,
                    })
                    .collect()
            });
            (name, ret)
        })
        .collect()
}
/// Keys the scan counts as written on the scheduling side that it only reads: named in a function
/// that writes something else (#144 S2-4b; spec-144-s2-4 3.5, P5). Checked to be counted written,
/// readable and not writable on the scheduling caller's lists.
const SCHEDULING_READ_ONLY: &[&str] = &["platform/volumetypes"];

/// Families on the scheduling caller's lists that its code does not use yet (#144 S2-4b round 1,
/// M1): none. `platform/hostnetworks` is not here: it is on neither list (no pass reads it).
const SCHEDULING_LISTED_UNUSED: &[&str] = &[];

/// The sites of the scheduling side.
fn scheduling_sites() -> Vec<(&'static (String, String), &'static Site)> {
    SCAN.sites
        .iter()
        .filter(|((f, g), _)| sides_of(f, g).is_some_and(|s| s.contains(&Scheduling)))
        .collect()
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 1; fails first: the passes took `&Controller` and called
/// its store): no function of the scheduling side calls a method of the store itself or names a
/// store, and none calls Raft (`raft()`) or a read of the replica's own copy (`local_`); each
/// reaches the store through the scheduling caller's handle, whose every call is checked against
/// its lists. Functions shared with another side count (they take `&impl Kv`).
#[test]
fn the_scheduling_side_calls_no_store_but_through_the_seam() {
    let scheduling = scheduling_sites();
    let direct = reaching_the_store(&scheduling);
    assert!(
        direct.is_empty(),
        "scheduling functions that reach the store itself:{}",
        direct.concat()
    );
    let raft: Vec<_> = scheduling
        .iter()
        .filter(|(_, s)| {
            s.methods
                .iter()
                .any(|m| m == "raft" || m.starts_with("local_"))
        })
        .map(|((f, g), s)| format!("\n    {f} {g}: {:?}", s.methods))
        .collect();
    assert!(
        raft.is_empty(),
        "scheduling functions that call Raft or read the replica's copy:{}",
        raft.concat()
    );
    // The scan sees the handle's calls: the scheduling side reads and writes through it.
    let through = |w: bool| {
        scheduling
            .iter()
            .any(|(_, s)| !s.methods.is_empty() && s.writes == w)
    };
    assert!(
        through(true) && through(false),
        "no call through the handle seen"
    );
    // The check itself: `raft` and a `local_` read are seen as methods of the handle's binding.
    let files = [file(
        "crates/x/src/lib.rs",
        "torngat_x",
        "crate",
        "fn a(seam: &Seam) { seam.raft(); } fn b(seam: &Seam) { seam.local_peek(&k); }",
    )];
    let m: BTreeMap<String, Method> = [
        ("raft".into(), Method::default()),
        ("local_peek".into(), Method::default()),
    ]
    .into();
    let sites = analyze(&files, &m, &m);
    for (g, want) in [("a", "raft"), ("b", "local_peek")] {
        let s = sites.get(&("crates/x/src/lib.rs".into(), g.to_string()));
        assert!(s.is_some_and(|s| s.methods.contains(want)), "{g}");
    }
}

/// Files of the scheduling side that make no store call, so that [`SIDES`] cannot list them: the
/// names scans of the scheduling side read them beside the paths of [`SIDES`] with that side. Each
/// must exist and have no path of [`SIDES`] of its own.
const SCHEDULING_FILES_WITHOUT_SITES: &[&str] = &[
    // The scheduling program's start (#144 S2-8c).
    "crates/torngatd/src/schedule.rs",
];

/// Whether the names scans read `p` as a file of the scheduling side.
fn is_scheduling(p: &str) -> bool {
    SCHEDULING_FILES_WITHOUT_SITES.contains(&p)
        || path_of(p).is_some_and(|(_, s)| s.contains(&Scheduling))
}

/// The words of `t` (code without comments and tests) that name a listener, TCP or UDP, an HTTP or
/// gRPC server, or uploads.
fn names_a_listener_tcp_or_an_upload(t: &[Tok]) -> BTreeSet<&'static str> {
    const WORDS: &[&str] = &[
        "TcpListener",
        "TcpStream",
        "TcpSocket",
        "UdpSocket",
        "UnixListener",
        "TcpIncoming",
        "bind",
        "bind_named",
        "axum",
        "hyper",
        "reqwest",
        "Uploads",
        "torngat_uploads",
    ];
    let named = |x: &Tok| match x {
        Tok::Ident(w) => WORDS.iter().find(|k| **k == w.as_str()).copied(),
        _ => None,
    };
    t.iter().filter_map(named).collect()
}

/// S8-N1 (#144 S2-8c): the files of the scheduling side, the program's start among them, name no
/// listener, no TCP and no upload ([`names_a_listener_tcp_or_an_upload`]). A source check: the
/// boundary is the unit's sandbox (`the_scheduling_unit_has_no_network_no_state_and_no_capability`).
#[test]
fn the_scheduling_program_names_no_listener_no_upload_and_no_tcp() {
    let files = read_files(&root());
    for f in SCHEDULING_FILES_WITHOUT_SITES {
        assert!(path_of(f).is_none(), "{f} has a path of SIDES");
        assert!(files.iter().any(|x| x.path == *f), "{f} is not read");
    }
    let found: Vec<_> = files
        .iter()
        .filter(|f| is_scheduling(&f.path))
        .flat_map(|f| {
            let words = names_a_listener_tcp_or_an_upload(&f.toks).into_iter();
            words.map(|w| (f.path.clone(), w))
        })
        .collect();
    assert!(found.is_empty(), "{found:?}");
    // The matcher sees them, where the programs of the API open their uploads and as written.
    let api = files
        .iter()
        .find(|f| f.path == "crates/torngatd/src/api_program.rs")
        .unwrap();
    assert!(names_a_listener_tcp_or_an_upload(&api.toks).contains("Uploads"));
    let seen = names_a_listener_tcp_or_an_upload(&lex(
        "tokio::net::TcpListener::bind(a); x.unbind(); \"TcpStream\"; upload(1)",
    ));
    assert_eq!(seen, ["TcpListener", "bind"].into());
}

/// The functions that those of file `path` may call, in the workspace but the store, each with the one
/// that led to it (the file's own: themselves): calls by path as [`resolve`] follows them, `T::f()`
/// by its name in the files that define `T`, and `x.f()` by its name in the caller's file and in
/// those that define the types that one imports. A type the file never names (what a call returned)
/// is not known.
fn reached_from(files: &[File], path: &str) -> BTreeMap<(usize, usize), (usize, usize)> {
    let start = files.iter().position(|f| f.path == path).expect(path);
    let mut todo: Vec<_> = (0..files[start].funcs.len()).map(|k| (start, k)).collect();
    let mut out: BTreeMap<_, _> = todo.iter().map(|n| (*n, *n)).collect();
    let mut defined: BTreeMap<(&str, &str), BTreeSet<usize>> = BTreeMap::new();
    for (i, f) in files.iter().enumerate() {
        for w in f.toks.windows(2) {
            if let [Tok::Ident(kind), Tok::Ident(ty)] = w
                && ["struct", "enum", "trait"].contains(&kind.as_str())
            {
                defined.entry((&f.krate, ty)).or_default().insert(i);
            }
        }
    }
    let methods = |file: usize, name: &str| -> Vec<(usize, usize)> {
        let funcs = files[file].funcs.iter().enumerate();
        let named = funcs.filter(|(_, g)| g.method && g.name == name);
        named.map(|(k, _)| (file, k)).collect()
    };
    while let Some(at @ (fi, k)) = todo.pop() {
        let f = &files[fi];
        let body = &f.toks[f.funcs[k].body.0..f.funcs[k].body.1];
        // The files that define the type a path names, its first name imported or as it is.
        let homes = |p: &[String]| -> BTreeSet<usize> {
            let whole = f.imports.get(&p[0]).map_or(p, Vec::as_slice);
            let mut names = whole.iter().chain(&p[1..]);
            let Some(ty) = names.find(|s| s.starts_with(|c: char| c.is_uppercase())) else {
                return BTreeSet::new();
            };
            let krate = match whole[0].as_str() {
                c if c.starts_with("torngat_") => c,
                _ => &f.krate,
            };
            let of = defined.get(&(krate, ty.as_str()));
            of.cloned().unwrap_or_default()
        };
        let mut next = Vec::new();
        for p in calls(body) {
            next.extend(resolve(files, fi, &p));
            if let [ty @ .., name] = p.as_slice()
                && !ty.is_empty()
            {
                let own = (ty == ["Self"]).then_some(fi);
                let at = homes(ty).into_iter().chain(own);
                next.extend(at.flat_map(|h| methods(h, name)));
            }
        }
        let mut known = BTreeSet::from([fi]);
        known.extend(
            f.imports
                .keys()
                .flat_map(|n| homes(std::slice::from_ref(n))),
        );
        for w in body.windows(3) {
            if let [Tok::Punct('.'), Tok::Ident(name), Tok::Punct('(')] = w {
                next.extend(known.iter().flat_map(|h| methods(*h, name)));
            }
        }
        for n in next {
            if let std::collections::btree_map::Entry::Vacant(e) = out.entry(n) {
                e.insert(at);
                todo.push(n);
            }
        }
    }
    out
}

/// The words of a listener, TCP or an upload in what the customers' program runs: (file, function,
/// words). The customers' API's listeners, its uploads' directory and the local socket on which it
/// gives them to the serving program.
const CUSTOMERS_PROGRAM_NAMES: &[(&str, &str, &[&str])] = &[
    // The API's two listeners: opened with the controller's TLS, served by the API server's router.
    ("crates/apiserver/src/error.rs", "into_response", &["axum"]),
    ("crates/apiserver/src/lib.rs", "serve", &["axum", "hyper"]),
    ("crates/apiserver/src/lib.rs", "serve_app", &["TcpStream"]),
    (
        "crates/apiserver/src/lib.rs",
        "serve_tls_until",
        &["TcpStream"],
    ),
    (
        "crates/apiserver/src/lib.rs",
        "serve_customers_until",
        &["TcpStream"],
    ),
    (
        "crates/controller/src/tls.rs",
        "api_incoming_of",
        &["TcpListener", "TcpStream"],
    ),
    ("crates/controller/src/tls.rs", "handshake", &["TcpStream"]),
    (
        "crates/controller/src/tls.rs",
        "incoming_diverted",
        &["TcpListener", "TcpStream"],
    ),
    ("crates/controller/src/tls.rs", "listen", &["TcpListener"]),
    (
        "crates/controller/src/tls.rs",
        "listen_for_browsers",
        &["TcpListener"],
    ),
    (
        "crates/controller/src/tls.rs",
        "listen_with",
        &["TcpListener", "TcpSocket", "bind"],
    ),
    ("crates/controller/src/tls.rs", "offer", &["TcpStream"]),
    (
        "crates/controller/src/tls.rs",
        "queued",
        &["TcpListener", "TcpStream"],
    ),
    // The clean-up of its uploads.
    ("crates/controller/src/uploads.rs", "clean_up", &["Uploads"]),
    (
        "crates/controller/src/uploads.rs",
        "run_for_projects",
        &["Uploads"],
    ),
    (
        "crates/controller/src/uploads.rs",
        "sweep_once",
        &["Uploads"],
    ),
    // Their server on the local channel, and its socket.
    ("crates/seam/src/channel/uploads.rs", "new", &["Uploads"]),
    (
        "crates/seam/src/server/socket.rs",
        "bind_named",
        &["UnixListener", "bind", "bind_named"],
    ),
    (
        "crates/torngatd/src/seam_sockets.rs",
        "bind_beside",
        &["bind_named"],
    ),
    // Their directory, opened as the operators' program opens its own.
    (
        "crates/torngatd/src/api_program.rs",
        "uploads",
        &["Uploads", "torngat_uploads"],
    ),
];

/// Every function that names a link, an endpoint or another caller among those that [`reached_from`]
/// takes for ones the customers' program may run, and why it gives that program none of them.
const NAMED_AND_NOT_GIVEN: &[(&str, &str, &[&str])] = &[
    // Not run: `Controller::new`, found for `Stop::new` in the same file, and what that one calls.
    ("crates/controller/src/lib.rs", "new", &["links"]),
    (
        "crates/controller/src/serving.rs",
        "new",
        &["Links", "Liveness", "links"],
    ),
    // Not run: the two handles on the store itself, which only the controller program has.
    ("crates/seam/src/lib.rs", "scheduling", &["Scheduling"]),
    ("crates/seam/src/lib.rs", "serving", &["Serving"]),
    // Not run: the seam's server, which only the controller program has. It follows the lead on the
    // scheduling program's socket.
    ("crates/seam/src/server/mod.rs", "serve", &["Scheduling"]),
    // What each caller has, by the caller: this program connects as `Caller::Tenant`.
    ("crates/seam/src/bounds.rs", "of", CALLERS),
    ("crates/seam/src/lib.rs", "reads", CALLERS),
    ("crates/seam/src/server/mod.rs", "calls", CALLERS),
];

/// The callers but the customers' that are named in what the program's file reaches.
const CALLERS: &[&str] = &["Platform", "Scheduling", "Serving"];

/// The words of `t` that name what the nodes' side of the serving program has: the links to nodes and
/// when they were heard, their index, the control and the join endpoint, the boot attestations' relay, the
/// liveness stream, what that program says of itself, and a caller but the customers'.
fn names_a_link_or_an_endpoint(t: &[Tok]) -> BTreeSet<&str> {
    const WORDS: &[&str] = &[
        "Links",
        "links",
        "Liveness",
        "NodeIndex",
        "node_index",
        "serve_join",
        "JoinService",
        "JoinPass",
        "ControlService",
        "ControlServiceServer",
        "BootRelay",
        "HeardThrough",
        "bind_heard",
        "bind_consoles",
        "with_scheduler_says",
        "report_serving",
    ];
    let words = t.iter().filter_map(|x| match x {
        Tok::Ident(w) => Some(w.as_str()),
        _ => None,
    });
    let mut out: BTreeSet<_> = words.filter(|w| WORDS.contains(w)).collect();
    for w in t.windows(4) {
        if let [
            Tok::Ident(c),
            Tok::Punct(':'),
            Tok::Punct(':'),
            Tok::Ident(who),
        ] = w
            && c == "Caller"
            && CALLERS.contains(&who.as_str())
        {
            out.insert(who);
        }
    }
    out
}

/// A call through the agent's crate root, which only re-exports the function, is followed into the
/// module that has it ([`resolve`]): the scans of the programs read what writes their private files.
#[test]
fn the_scan_follows_the_agent_s_re_exports() {
    let files = read_files(&root());
    let reached = reached_from(&files, "crates/torngatd/src/tenant.rs");
    let found: BTreeSet<(&str, &str)> = reached
        .keys()
        .map(|&(i, k)| (files[i].path.as_str(), files[i].funcs[k].name.as_str()))
        .collect();
    for name in ["replace_private", "write_replacing"] {
        assert!(
            found.contains(&("crates/agent/src/certs.rs", name)),
            "{name}: {found:?}"
        );
    }
}

/// #571: the customers' program names no link to a node, no control or join endpoint and no other
/// caller of the controller program ([`names_a_link_or_an_endpoint`]) in its own file; in the functions
/// it runs ([`reached_from`]) those that do are exactly [`NAMED_AND_NOT_GIVEN`]. Its own file
/// names no listener and no upload of a kind of its own; in those functions the words are exactly
/// [`CUSTOMERS_PROGRAM_NAMES`]: its two listeners, its uploads and the local socket it gives them on.
/// Not seen: a method of a type the calling file never names, a call through a
/// `pub use` of another crate than the agent's ([`resolve`]; such as
/// `torngat_controller::serve_join`; the word itself is), and tonic's own
/// `serve(addr)`, which names no listener. What a running one listens on is seen on a node
/// (`image/test/hardening.sh`).
#[test]
fn the_customers_program_names_no_link_and_no_endpoint() {
    let files = read_files(&root());
    let path = "crates/torngatd/src/tenant.rs";
    let program = files.iter().find(|f| f.path == path).expect(path);
    let found = names_a_listener_tcp_or_an_upload(&program.toks);
    assert!(found.is_empty(), "{found:?}");
    let found = names_a_link_or_an_endpoint(&program.toks);
    assert!(found.is_empty(), "{found:?}");
    // The matcher sees them, in the program that has them.
    let serve = "crates/torngatd/src/serve.rs";
    let serve = files.iter().find(|f| f.path == serve).expect(serve);
    let seen = names_a_link_or_an_endpoint(&serve.toks);
    for w in ["links", "serve_join", "JoinPass", "bind_heard", "Serving"] {
        assert!(seen.contains(w), "{w}: {seen:?}");
    }

    let (links, found, ways) = named_in_what_runs(&files, path);
    assert_eq!(links, pins(NAMED_AND_NOT_GIVEN));
    assert_eq!(found, pins(CUSTOMERS_PROGRAM_NAMES), "found by:\n{ways}");
}

/// What the functions of the operators' program name beside what [`CUSTOMERS_PROGRAM_NAMES`] and
/// [`NAMED_AND_NOT_GIVEN`] have: (file, function, words).
const OPERATORS_PROGRAM_NAMES: &[(&str, &str, &[&str])] = &[
    // The clean-up of its uploads, and their directory in its state.
    ("crates/controller/src/uploads.rs", "run", &["Uploads"]),
    ("crates/torngatd/src/platform.rs", "state", &["Uploads"]),
    // What each caller has, by the caller: this program connects as `Caller::Platform`.
    ("crates/seam/src/lib.rs", "server_roles", CALLERS),
    ("crates/torngatd/src/platform.rs", "start", &["Platform"]),
];

/// #571: the operators' program names no link to a node, no control or join endpoint and no other
/// caller of the controller program than its own; in the functions it runs, what does is what the
/// customers' program's pins have, and [`OPERATORS_PROGRAM_NAMES`]. With what that scan does not see.
#[test]
fn the_operators_program_names_no_link_and_no_endpoint() {
    let files = read_files(&root());
    let path = "crates/torngatd/src/platform.rs";
    let program = files.iter().find(|f| f.path == path).expect(path);
    let found = names_a_link_or_an_endpoint(&program.toks);
    assert_eq!(found, ["Platform"].into());

    let (links, mut found, ways) = named_in_what_runs(&files, path);
    found.extend(links);
    let known = [NAMED_AND_NOT_GIVEN, CUSTOMERS_PROGRAM_NAMES].map(pins);
    found.retain(|of, words| !known.iter().any(|k| k.get(of) == Some(words)));
    assert_eq!(found, pins(OPERATORS_PROGRAM_NAMES), "found by:\n{ways}");
}

/// #571: no program but those of the API serves a side of it: its state, its router and its listeners are
/// named in their files alone (and one listener's in the pages' program, which has no API); and the
/// serving program's start names no upload of its own.
#[test]
fn only_the_programs_of_the_api_serve_it() {
    const WORDS: [&str; 5] = [
        "serve_tls_until",
        "serve_customers_until",
        "api_incoming_of",
        "api_listener",
        "AppState",
    ];
    let files = read_files(&root());
    let named = |f: &File| {
        f.toks
            .iter()
            .any(|t| matches!(t, Tok::Ident(w) if WORDS.contains(&w.as_str())))
    };
    let daemon = "crates/torngatd/src/";
    let found: BTreeSet<_> = files
        .iter()
        .filter(|f| named(f))
        .filter_map(|f| f.path.strip_prefix(daemon))
        .collect();
    let of = [
        "api_program.rs",
        "platform.rs",
        "standby_api.rs",
        "tenant.rs",
        "tenant/browsers.rs",
        "web.rs",
    ];
    assert_eq!(found, of.into());
    let serve = "crates/torngatd/src/serve.rs";
    let serve = files.iter().find(|f| f.path == serve).expect(serve);
    let found = names_a_listener_tcp_or_an_upload(&serve.toks);
    assert!(found.is_empty(), "{found:?}");
}

/// The words of a file's function: (file, function) to the words.
type Named<'a> = BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>;

/// A pinned list of (file, function, words) as [`Named`].
fn pins(of: &[(&'static str, &'static str, &[&'static str])]) -> Named<'static> {
    of.iter()
        .map(|(f, g, w)| ((*f, *g), w.iter().copied().collect()))
        .collect()
}

/// In the functions that [`reached_from`] the program's file `path`: the words of
/// [`names_a_link_or_an_endpoint`], those of [`names_a_listener_tcp_or_an_upload`], and how each of the
/// latter's functions was reached.
fn named_in_what_runs<'a>(files: &'a [File], path: &str) -> (Named<'a>, Named<'a>, String) {
    let (mut links, mut found) = (Named::new(), Named::new());
    let mut ways = String::new();
    let reached = reached_from(files, path);
    for (i, k) in reached.keys().copied() {
        let (f, g) = (&files[i], &files[i].funcs[k]);
        let words = names_a_link_or_an_endpoint(&f.toks[g.sig..g.body.1]);
        if !words.is_empty() {
            links.entry((&f.path, &g.name)).or_default().extend(words);
        }
        let words = names_a_listener_tcp_or_an_upload(&f.toks[g.sig..g.body.1]);
        if !words.is_empty() {
            found.entry((&f.path, &g.name)).or_default().extend(words);
            let mut at = (i, k);
            while reached[&at] != at {
                let func = &files[at.0].funcs[at.1];
                ways += &format!("{}: {} <- ", files[at.0].path, func.name);
                at = reached[&at];
            }
            ways += "its own file\n";
        }
    }
    (links, found, ways)
}

/// The words of `t` (code without comments and tests) that name a key, the CA or a link: the
/// platform key (`platform_key`, `PlatformKey`), the keys, PKI, attestation and boot trust crates
/// (`torngat_keys`, `torngat_pki`, `torngat_attest`, `torngat_boottrust`), the controller's key
/// modules as paths (`volume_keys::`, `controller_keys::`), the controller itself, which holds
/// them all (`Controller`, but a tuple variant of that name: `PlaceError::Controller(..)`), a
/// field `links` or `ca` (`.links`, `.ca`), and the boot attestations' nonces (`boot_nonces`).
fn names_a_key_a_ca_or_a_link(t: &[Tok]) -> BTreeSet<&'static str> {
    const WORDS: &[&str] = &[
        "platform_key",
        "PlatformKey",
        "torngat_keys",
        "torngat_pki",
        "torngat_attest",
        "torngat_boottrust",
        "boot_nonces",
    ];
    const FIELDS: &[(&str, &str)] = &[("links", ".links"), ("ca", ".ca")];
    const PATHS: &[(&str, &str)] = &[
        ("volume_keys", "volume_keys::"),
        ("controller_keys", "controller_keys::"),
    ];
    let mut out = BTreeSet::new();
    for (i, x) in t.iter().enumerate() {
        if let Tok::Ident(w) = x {
            if let Some(found) = WORDS.iter().find(|k| **k == w.as_str()) {
                out.insert(*found);
            } else if is_punct(t.get(i.wrapping_sub(1)), '.')
                && let Some((_, f)) = FIELDS.iter().find(|(k, _)| *k == w.as_str())
            {
                out.insert(*f);
            } else if is_punct(t.get(i + 1), ':')
                && is_punct(t.get(i + 2), ':')
                && let Some((_, p)) = PATHS.iter().find(|(k, _)| *k == w.as_str())
            {
                out.insert(*p);
            } else if w == "Controller" && !is_punct(t.get(i + 1), '(') {
                out.insert("Controller");
            }
        }
    }
    out
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 2): the files of the scheduling side (the paths of [`SIDES`]
/// with that side), without their comments and tests, name no key, no CA, no link and not the
/// `Controller` ([`names_a_key_a_ca_or_a_link`]). A regression guard: before S2-4b the passes were
/// given the whole `Controller` (its keys, links and CA in it), but named none of the words it
/// checks then, so it failed first only because the context's file (`sched.rs`) did not exist; a
/// pass that names one now (`s.links`, `controller_keys::`, the `Controller`) fails it. A source
/// check of the sentence in docs/ARCHITECTURE.md ("The scheduling code holds no store, no key, no
/// CA and no link"): a key reached under another name would pass it; the handle's lists at run
/// time are the boundary, and the context the code is given ([`torngat_controller::Sched`]) holds
/// none of them.
#[test]
fn the_scheduling_side_names_no_key_no_ca_and_no_link() {
    let files = read_files(&root());
    let checked: Vec<_> = files.iter().filter(|f| is_scheduling(&f.path)).collect();
    assert!(checked.len() >= 12, "{} scheduling files", checked.len());
    let found: Vec<_> = checked
        .iter()
        .flat_map(|f| {
            names_a_key_a_ca_or_a_link(&f.toks)
                .into_iter()
                .map(|w| (f.path.clone(), w))
        })
        .collect();
    assert!(
        found.is_empty(),
        "scheduling files that name a key, the CA or a link: {found:?}"
    );
    // Neither does the context itself: what the scheduling code is given.
    let sched = std::fs::read_to_string(root().join("crates/controller/src/sched.rs")).unwrap();
    let words = names_a_key_or_a_store_file(&lex(&sched));
    assert!(words.is_empty(), "the context names {words:?}");
    // The matcher itself: each form is seen, and only as itself.
    let seen = names_a_key_a_ca_or_a_link(&lex(
        "self.platform_key; use torngat_pki::Ca; torngat_attest::boot::Nonces; \
         use torngat_boottrust::x; ctl.links.prove_boot(); ctl.ca.clone(); ctl.boot_nonces; \
         use torngat_keys::PlatformKey; crate::volume_keys::is_destroyed(); \
         controller_keys::ready_once(); fn f(c: &Controller) {}",
    ));
    let all: BTreeSet<&str> = [
        "platform_key",
        "PlatformKey",
        "torngat_keys",
        "volume_keys::",
        "controller_keys::",
        "Controller",
        "torngat_pki",
        "torngat_attest",
        "torngat_boottrust",
        ".links",
        ".ca",
        "boot_nonces",
    ]
    .into();
    assert_eq!(seen, all);
    assert!(
        names_a_key_a_ca_or_a_link(&lex(
            "links::Links; let ca = 1; caller.uid; s.cancel(); \"the ca\"; my_platform_keys; \
             let volume_keys = 1; PlaceError::Controller(e); enum E { Controller(X) }"
        ))
        .is_empty()
    );
}

/// #144 S2-4c (spec-144-s2-4 5.2; fails first: `boot.rs` asked `ctl.links.prove_boot` and
/// `controller_keys.rs` compared `ctl.links.stream_of`): the boot attestation's code, which makes the
/// nonce and checks the quote, names no link (`.links`, [`names_a_key_a_ca_or_a_link`], without
/// comments and tests). It reaches the node only through the relay the controller is given
/// (`BootRelay`), which the serving code fills; a source check, so a link reached under another
/// name would pass it.
#[test]
fn the_boot_attestation_names_no_link() {
    let files = read_files(&root());
    for path in [
        "crates/controller/src/boot.rs",
        "crates/controller/src/controller_keys.rs",
    ] {
        let file = files.iter().find(|f| f.path == path).unwrap();
        let words = names_a_key_a_ca_or_a_link(&file.toks);
        assert!(!words.contains(".links"), "{path} names a link");
    }
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 3; fails first: the controller's round and its tick were
/// listed with two sides, the controller program's and the scheduling program's): each of the two
/// rounds has one side. The scheduling round (`sched.rs`, `tick` and `round`) is the scheduling
/// program's, through its handle; the controller's own loop (`housekeeping.rs`, `once`) is the
/// controller program's. No function of either file is listed in [`FUNCTIONS`] with another side,
/// and no row of [`FUNCTIONS`] gives a function of `lib.rs` both.
#[test]
fn each_round_has_one_side() {
    let one = |file: &str, side: Side, funcs: &[&str]| {
        let sites: Vec<_> = SCAN.sites.keys().filter(|(f, _)| f == file).collect();
        for g in funcs {
            assert!(
                sites.iter().any(|(_, h)| h == g),
                "{file} {g}: not a site of the scan"
            );
        }
        for (f, g) in sites {
            assert_eq!(sides_of(f, g), Some(&[side][..]), "{f} {g}");
        }
    };
    one(
        "crates/controller/src/sched.rs",
        Scheduling,
        &["tick", "round"],
    );
    one(
        "crates/controller/src/housekeeping.rs",
        Controller,
        &["once"],
    );
    let both: Vec<_> = FUNCTIONS
        .iter()
        .filter(|(f, _, s)| {
            *f == "crates/controller/src/lib.rs"
                && s.contains(&Controller)
                && s.contains(&Scheduling)
        })
        .collect();
    assert!(both.is_empty(), "rounds with two sides: {both:?}");
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 9; fails first: the scheduling side read `keys/volumes` and,
/// before S2-4n, wrote `platform/providernetworks`): the keys the scan finds on the scheduling side
/// are on the scheduling caller's lists, the ones its handle enforces
/// (`torngat_seam::SCHEDULING_READS`, `SCHEDULING_WRITES`), but what the scan counts as written and
/// the code only reads ([`SCHEDULING_READ_ONLY`]: on the read list, not on the write list). And
/// the reverse (#144 S2-4b round 1, M1): each family on the handle's lists is in the scan's pinned
/// lists ([`SCHEDULING_READS`], [`SCHEDULING_WRITES`], which
/// `the_key_prefixes_of_each_side_are_pinned` holds to what the scan finds), but a family listed
/// for the scheduling program that its code does not use yet ([`SCHEDULING_LISTED_UNUSED`], by
/// name): a family added to the handle's lists fails here until the code uses it or it is stated.
#[test]
fn the_scheduling_side_s_keys_are_on_the_seam_s_lists() {
    let (reads, writes) = families(Scheduling);
    let off = |found: &[String], list: &torngat_seam::List| -> Vec<String> {
        found
            .iter()
            .filter(|f| !list.holds_prefix(f.trim_end_matches('/')))
            .cloned()
            .collect()
    };
    let written: Vec<String> = writes
        .iter()
        .filter(|f| !SCHEDULING_READ_ONLY.contains(&f.as_str()))
        .cloned()
        .collect();
    let reads_off = off(&reads, &torngat_seam::SCHEDULING_READS);
    let writes_off = off(&written, &torngat_seam::SCHEDULING_WRITES);
    assert!(
        reads_off.is_empty() && writes_off.is_empty(),
        "read off the list: {reads_off:?}; written off the list: {writes_off:?}"
    );
    for fam in SCHEDULING_READ_ONLY {
        assert!(
            writes.iter().any(|w| w == fam),
            "{fam}: no longer counted as written"
        );
        assert!(torngat_seam::SCHEDULING_READS.holds_prefix(fam), "{fam}");
        assert!(
            !torngat_seam::SCHEDULING_WRITES.holds_prefix(fam),
            "{fam} is writable: not read only"
        );
    }
    // The check itself: a key record is on neither list.
    assert!(!torngat_seam::SCHEDULING_READS.holds_prefix("keys/volumes"));
    assert!(!torngat_seam::SCHEDULING_WRITES.holds_prefix("keys/volumes"));
    // The reverse: what the handle allows, the code uses (or it is stated).
    for (list, pinned, what) in [
        (&torngat_seam::SCHEDULING_READS, SCHEDULING_READS, "read"),
        (
            &torngat_seam::SCHEDULING_WRITES,
            SCHEDULING_WRITES,
            "written",
        ),
    ] {
        assert!(
            list.but.is_empty(),
            "a `but` on the {what} list: {:?}",
            list.but
        );
        let unused: Vec<&str> = list
            .allowed
            .iter()
            .filter(|f| !pinned.contains(*f) && !SCHEDULING_LISTED_UNUSED.contains(*f))
            .copied()
            .collect();
        assert!(
            unused.is_empty(),
            "on the handle's {what} list, not {what} by the scheduling code: {unused:?}"
        );
    }
    for fam in SCHEDULING_LISTED_UNUSED {
        assert!(
            !SCHEDULING_READS.contains(fam) && !SCHEDULING_WRITES.contains(fam),
            "{fam}: used now, no longer to be stated"
        );
        assert!(
            torngat_seam::SCHEDULING_READS.allowed.contains(fam)
                || torngat_seam::SCHEDULING_WRITES.allowed.contains(fam),
            "{fam}: on neither list"
        );
    }
}

/// Keyspaces of which the serving program's lists hold a part alone, where the scan tells keys apart
/// by keyspace only: (keyspace, what of it is on the list of reads, of writes). Exact, so that a part
/// added to a list is seen here; that the program reads and writes no other is shown by the tests of
/// its services, each on its caller's handle.
const SERVING_PARTS: &[(&str, &[&str], &[&str])] = &[
    ("network", &["network/allocations", "network/orgs"], &[]),
    ("ops", &["ops/operations"], &["ops/operations"]),
];

/// S2-2: the keys the scan finds on the serving side are on the serving program's lists, the ones
/// its handle enforces (`torngat_seam::SERVING_READS`, `SERVING_WRITES`), or are of a keyspace of
/// [`SERVING_PARTS`]: a family read whole (`platform/raft/`) must be readable whole. And the reverse,
/// since the API is no part of that program (#571): what the lists hold, its code uses. What the API
/// touches is held by `the_api_s_sides_keys_are_on_their_callers_lists`.
#[test]
fn the_serving_side_s_keys_are_on_the_seam_s_lists() {
    let (reads, writes) = families(Serving);
    let lists = [&torngat_seam::SERVING_READS, &torngat_seam::SERVING_WRITES];
    for (i, (found, list)) in [&reads, &writes].into_iter().zip(lists).enumerate() {
        let part = |fam: &str| {
            let of = SERVING_PARTS.iter().find(|(keyspace, ..)| *keyspace == fam);
            of.map(|(_, reads, writes)| [*reads, *writes][i])
        };
        let off: Vec<_> = found
            .iter()
            .filter(|f| {
                let whole = list.holds_prefix(f.trim_end_matches('/'));
                !whole && part(f).is_none_or(<[_]>::is_empty)
            })
            .collect();
        assert!(off.is_empty(), "{i}: off the list: {off:?}");
        assert!(list.but.is_empty(), "{i}: {:?}", list.but);
        // Each place of the list is one that the code touches, by its family or as a part.
        let unused: Vec<_> = list
            .allowed
            .iter()
            .filter(|a| {
                let keyspace = a.split('/').next().unwrap_or_default();
                let of = part(keyspace).is_some_and(|parts| parts.contains(a));
                !found.iter().any(|f| f == *a || (of && f == keyspace))
            })
            .collect();
        assert!(unused.is_empty(), "{i}: on the list and unused: {unused:?}");
        for (keyspace, ..) in SERVING_PARTS {
            let of = |a: &&&str| a.split('/').next() == Some(keyspace);
            let held: Vec<_> = list.allowed.iter().filter(of).copied().collect();
            assert_eq!(part(keyspace), Some(&held[..]), "{i}: {keyspace}");
        }
    }
    // Each key that a function of the API names only in a condition: of one that writes and names it,
    // readable by the operators' caller, whose routes they are (the handle checks a condition against
    // the read list), and not writable (were it, the entry would hide a real write from the check of
    // the API's keys).
    let operators = Caller::Platform;
    for (f, g, fam) in CONDITION_ONLY {
        let site = SCAN.sites.get(&(f.to_string(), g.to_string()));
        assert!(
            site.is_some_and(|s| s.writes && s.families.contains(*fam)),
            "{f} {g}: no longer a write that names {fam}"
        );
        assert_eq!(api_sides(f), [operators], "{f}");
        assert!(operators.reads().holds_prefix(fam), "{fam}");
        assert!(
            !operators.writes().holds_prefix(fam),
            "{fam} is writable: not a condition only"
        );
    }
    // The check itself: a key record, the whole of `platform/raft`, an identity written.
    assert!(!torngat_seam::SERVING_READS.holds_prefix("keys/volumes"));
    assert!(!torngat_seam::SERVING_READS.holds_prefix("platform/raft"));
    assert!(!torngat_seam::SERVING_WRITES.holds_prefix("platform/nodeidentities"));
}

/// Why both sides of the API run a file's functions: the operators' routes of the platform need them.
const SHARED: &str = "routes of the platform use it";
/// As [`SHARED`]: only the routes in the platform's own organization, which the operators' side serves.
const OF_SYSTEM: &str = "the routes in the platform's own organization (#553)";

/// The files outside `platform/` whose functions the operators' side runs too, each with why.
const OPERATORS_TOO: [(&str, &str); 22] = [
    ("access_requests.rs", SHARED),
    ("admin_keys.rs", SHARED),
    ("auth.rs", SHARED),
    ("creates.rs", SHARED),
    ("crud.rs", SHARED),
    ("custom_roles.rs", OF_SYSTEM),
    ("deny_rules.rs", OF_SYSTEM),
    ("eligibilities.rs", OF_SYSTEM),
    ("suspensions.rs", SHARED),
    ("handlers.rs", SHARED),
    ("identity_providers.rs", SHARED),
    ("images.rs", SHARED),
    ("load.rs", SHARED),
    ("networks.rs", OF_SYSTEM),
    ("external.rs", OF_SYSTEM),
    ("role_bindings.rs", SHARED),
    ("storage.rs", SHARED),
    ("tag_bindings.rs", OF_SYSTEM),
    ("tags.rs", OF_SYSTEM),
    ("tenancy.rs", SHARED),
    ("tenancy/delete.rs", SHARED),
    ("tenancy/platform.rs", OF_SYSTEM),
];

/// The sides of the API (#571) that run the functions of each file of the API which reaches the
/// store: the operators' alone in their directory, both in what [`OPERATORS_TOO`] names, else the
/// customers'. A new file is taken for the customers' alone, whose reads are the narrower ones; not so
/// their writes, of which each side has some that the other has not. One that the operators' side runs
/// too belongs in [`OPERATORS_TOO`].
fn api_sides(file: &str) -> &'static [Caller] {
    match file.strip_prefix("crates/apiserver/src/") {
        None => &[],
        Some(f) if f.starts_with("platform/") => &[Caller::Platform],
        Some(f) if OPERATORS_TOO.iter().any(|(both, _)| *both == f) => {
            &[Caller::Tenant, Caller::Platform]
        }
        Some(_) => &[Caller::Tenant],
    }
}

/// What each side of the API touches, as the scan finds it, is on its caller's lists (#571), but
/// what [`API_OFF_LIST`] gives with a reason. The scan tells keys apart by keyspace alone where a
/// list goes by `orgs`, and an organization from another nowhere: that a request stays there is shown
/// by the API's tests, each side's on its caller's handle (`testing::both_sides`).
///
/// What `clear` (`tenancy/delete.rs`) deletes counts here as only read, as it goes through `write_at`:
/// each side's lists of what it may write and delete, and the API's tests, are what holds it.
#[test]
fn the_api_s_sides_keys_are_on_their_callers_lists() {
    // `compute` is on a list that holds any part of it but the platform's own organization, `iam/orgs`
    // on one that leaves out that organization alone. So a write that is the operators' for that
    // organization only is off the list, and has its line below.
    let on = |list: &torngat_seam::List, family: &str| {
        let f = family.trim_end_matches('/');
        let below = |b: &&&str| b.starts_with(&format!("{f}/"));
        let but_one =
            list.holds_key(f) && (list.but.iter().filter(below)).all(|b| b.ends_with("/system"));
        list.holds_prefix(f)
            || but_one
            || (!f.contains('/')
                && (list.allowed.iter())
                    .any(|a| a.starts_with(&format!("{f}/")) && !a.ends_with("/orgs/system")))
    };
    let mut off = BTreeSet::new();
    let mut seen = [0, 0];
    for ((f, g), s) in &SCAN.sites {
        for caller in api_sides(f) {
            seen[usize::from(*caller == Caller::Platform)] += 1;
            for family in &s.families {
                let written = s.writes
                    && !CONDITION_ONLY.contains(&(f.as_str(), g.as_str(), family.as_str()));
                let held = on(caller.reads(), family)
                    && (!written
                        || on(caller.writes(), family)
                        || on(caller.deletes_only(), family));
                if !held {
                    off.insert((
                        f.as_str(),
                        g.as_str(),
                        format!("{caller:?}"),
                        family.as_str(),
                    ));
                }
            }
        }
    }
    let known = API_OFF_LIST
        .iter()
        .map(|(f, g, c, k, _)| (*f, *g, (*c).to_owned(), *k));
    assert_eq!(
        off,
        known.collect(),
        "off its side's list, or listed and gone"
    );
    assert!(seen.iter().all(|n| *n > 10), "{seen:?}");
    // What the API's programs run outside the API's own crate (the members' records, the clean-up of
    // uploads, what is on a node): on the lists of one of the two.
    let mut others = 0;
    for ((f, g), s) in &SCAN.sites {
        let of_api = sides_of(f, g).is_some_and(|sides| sides.contains(&Api));
        if !of_api || !api_sides(f).is_empty() {
            continue;
        }
        others += 1;
        for family in &s.families {
            let held = [Caller::Tenant, Caller::Platform].iter().any(|c| {
                on(c.reads(), family)
                    && (!s.writes || on(c.writes(), family) || on(c.deletes_only(), family))
            });
            assert!(held, "{f} {g}: {family} is off both lists");
        }
    }
    assert!(others > 10, "{others}");
}

/// Why the operators' caller does not hold what the writes of instances and volumes name: it writes
/// them in the platform's own organization alone.
const ONLY_IN_SYSTEM: &str = "of a project's routes: the operators' are `system`'s projects (#553)";

/// The keys that a function names and its side's caller may not touch so: (file, function, caller,
/// family, why). `Caller::Platform` here: named in a function that writes, and only read, or written
/// in the platform's own organization alone.
const API_OFF_LIST: &[(&str, &str, &str, &str, &str)] = &[
    (
        "crates/apiserver/src/crud.rs",
        "create_on_node_from",
        "Tenant",
        "platform/nodes",
        "of the operators' creates only (a pool, a host network)",
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "node_uid",
        "Tenant",
        "platform/nodes",
        "an instance's console and console output where the API holds the links itself (the \
         operators' side): the customers' program asks on the local channel (#571)",
    ),
    (
        "crates/apiserver/src/load.rs",
        "new",
        "Tenant",
        "iam/platform",
        "of a decision on the platform, which no customers' route asks",
    ),
    (
        "crates/apiserver/src/networks.rs",
        "delete_network",
        "Platform",
        "compute",
        "read only: the instances that use the network",
    ),
    (
        "crates/apiserver/src/load.rs",
        "new",
        "Tenant",
        "iam/platform/state",
        "of a decision on the platform, which no customers' route asks",
    ),
    (
        "crates/apiserver/src/role_bindings.rs",
        "may_make_admin",
        "Tenant",
        "iam/platform",
        "by the function that names any scope's: the users' routes ask it of their organization",
    ),
    (
        "crates/apiserver/src/role_bindings.rs",
        "resting",
        "Tenant",
        "iam/platform",
        "of the delete of a provider of the platform only: a customers' delete searches its organization",
    ),
    (
        "crates/apiserver/src/role_bindings.rs",
        "read_with",
        "Tenant",
        "iam/platform",
        "by the function that names any scope's: the platform is refused before it",
    ),
    (
        "crates/apiserver/src/tokens.rs",
        "read",
        "Tenant",
        "iam/platform",
        "by the function that names any scope's: only the providers of the organization in the path are read",
    ),
    (
        "crates/apiserver/src/tenancy/empty.rs",
        "refuse_in_use",
        "Tenant",
        "iam/platform",
        "by the function that names any scope's: only an organization is asked about",
    ),
    (
        "crates/apiserver/src/tenancy/delete.rs",
        "clear",
        "Tenant",
        "iam/platform",
        "by the function that names any scope's: only an organization or a project is cleared",
    ),
    (
        "crates/apiserver/src/tenancy/delete.rs",
        "clear",
        "Tenant",
        "holds/ended",
        "of the delete of an organization, the operators': a project's clears no suspension",
    ),
    (
        "crates/apiserver/src/tenancy/delete.rs",
        "clear",
        "Tenant",
        "platform/holdnotes",
        "of the delete of an organization, the operators': a project's clears no suspension",
    ),
    (
        "crates/apiserver/src/platform/pools.rs",
        "delete_pool",
        "Platform",
        "storage",
        "read only: the volumes on the pool",
    ),
    (
        "crates/apiserver/src/routes.rs",
        "all",
        "Tenant",
        "platform/hostnetworks",
        "the table of every route: a side's router has its own only",
    ),
    (
        "crates/apiserver/src/routes.rs",
        "all",
        "Tenant",
        "platform/storagepools",
        "the table of every route: a side's router has its own only",
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "create",
        "Platform",
        "compute",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "delete_then",
        "Platform",
        "compute",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/handlers.rs",
        "update_then",
        "Platform",
        "compute",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/storage.rs",
        "create_or_find",
        "Platform",
        "storage",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/storage.rs",
        "create_volume",
        "Platform",
        "storage",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/storage.rs",
        "delete_volume",
        "Platform",
        "storage",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/storage.rs",
        "undo",
        "Platform",
        "storage",
        ONLY_IN_SYSTEM,
    ),
    (
        "crates/apiserver/src/storage.rs",
        "update_volume",
        "Platform",
        "storage",
        ONLY_IN_SYSTEM,
    ),
];

/// S2-2 (owner's decision Q331 a): every use of `Seam::unbuilt_operation` is listed in
/// [`UNBUILT`] with the operation it hands the store to and the pull request that builds that
/// operation ([`BUILT_BY`]); a use not listed, or listed and gone, fails. Only a function of the
/// serving side or of an operation uses it.
#[test]
fn each_unbuilt_operation_is_listed_with_the_pr_that_builds_it() {
    let mut found: BTreeSet<(String, String, String)> = BTreeSet::new();
    for ((f, g), s) in &SCAN.sites {
        for op in &s.unbuilt {
            found.insert((f.clone(), g.clone(), op.clone()));
        }
    }
    let listed: BTreeSet<(String, String, String)> = UNBUILT
        .iter()
        .map(|(f, g, op, _)| (f.to_string(), g.to_string(), op.to_string()))
        .collect();
    let new: Vec<_> = found.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "uses of `unbuilt_operation` not listed in UNBUILT: {new:?}; listed and gone: {gone:?}"
    );
    for (f, g, op, pr) in UNBUILT {
        let by = BUILT_BY.iter().find(|(o, _)| o == op).map(|(_, p)| *p);
        assert_eq!(by, Some(*pr), "{f} {g}: {op} is built by {by:?}");
        assert!(
            sides_of(f, g).is_some_and(|s| s.iter().all(|x| matches!(x, Serving | Api | Op(_)))),
            "{f} {g}: not of the serving side, the API or an operation"
        );
    }
}

/// The scan's parts on small sources: what is a store call, a key, a test item, a call.
#[test]
fn the_scan_sees_what_it_must() {
    // The store's methods, from its source: a write takes a precondition or a transaction, a
    // keyed method names a key, a prefix or a transaction; a test helper and a function's body
    // are not methods.
    let methods = store_methods(
        "pub struct Store; impl Store {
            pub async fn get(&self, key: &Key) -> R { let x = 1; }
            pub async fn put(&self, key: Key, v: Vec<u8>, p: Precondition) -> R { fn inner() {} }
            pub async fn apply(&self, txn: Transaction) -> R { x }
            pub async fn dump(&self) -> Vec<(Key, V)> { x }
            pub fn id<N>(&self) -> u64 where N: Into<u64> { 1 }
            #[cfg(feature = \"test-util\")]
            pub fn stall(&self) {}
            fn private(&self) {}
        }",
    );
    let (r, rw, none) = (
        Method {
            writes: false,
            keyed: true,
        },
        Method {
            writes: true,
            keyed: true,
        },
        Method::default(),
    );
    let expected: BTreeMap<String, Method> = [
        ("apply".into(), rw),
        ("dump".into(), r),
        ("get".into(), r),
        ("id".into(), none),
        ("put".into(), rw),
    ]
    .into();
    assert_eq!(methods, expected);
    let real =
        store_methods(&std::fs::read_to_string(root().join("crates/store/src/lib.rs")).unwrap());
    let writes: Vec<_> = real
        .iter()
        .filter(|(_, m)| m.writes)
        .map(|(n, _)| n)
        .collect();
    // The two single-key writes and the two transactions, the pinned one included (#157 PR B1);
    // counted, not named: a file that names a transaction method is held to its callers' pin.
    assert_eq!(writes.len(), 4, "the store's writes: {real:?}");
    assert_eq!(
        (
            real["get"],
            real["put"],
            real["delete"],
            real["export"],
            real["id"]
        ),
        (r, rw, rw, r, none)
    );
    let methods: BTreeMap<String, Method> = [
        ("get".into(), r),
        ("put".into(), rw),
        ("delete".into(), rw),
        ("list".into(), r),
        ("id".into(), none),
    ]
    .into();
    // Comments and strings hide nothing and show nothing; test items are dropped.
    let src = r#"
        // store.put(k, v)
        /* store.delete(k) */
        fn a(store: &Store) { let x = "store.put("; store.get(&k); }
        #[cfg(test)]
        mod tests { fn b(store: &Store) { store.put(k, v, p); } }
        #[cfg(not(test))]
        fn c(kv: &torngat_store::Store) { kv.delete(k, p); kv.clone(); }
        #[test]
        fn d() { store.delete(k, p); }
        #[cfg(any(test, feature = "test-util"))]
        mod testing;
        mod real;
        struct S { #[cfg(test)] f: u8, g: u8 }
        #[cfg(test)]
        fn generic<A, B>(store: &Store) { store.put(k); }
        fn after(store: &Store) { store.list(&p); }
    "#;
    let (t, mods) = strip_tests(&lex(src));
    assert_eq!(mods, ["real"]);
    let names = store_names(&t);
    assert!(names.contains("kv"));
    let found: Vec<_> = store_calls(&t, &names, &methods)
        .into_iter()
        .map(|(_, m, does)| (m, does))
        .collect();
    assert_eq!(
        found,
        [
            ("get".into(), r),
            ("delete".into(), rw),
            ("list".to_string(), r)
        ]
    );
    // A test field ends at its comma: the struct and what follows it are kept whole.
    let after: Vec<_> = functions(&t).into_iter().map(|f| f.name).collect();
    assert_eq!(after, ["a", "c", "after"]);
    assert!(t.contains(&Tok::Ident("g".into())));
    // A store under another name, by a clone.
    let t = lex("fn e(c: &Ctl) { let s = c.store.clone(); s.list(&p); }");
    let found: Vec<_> = store_calls(&t, &store_names(&t), &methods)
        .into_iter()
        .map(|(_, m, _)| m)
        .collect();
    assert_eq!(found, ["list"]);
    // Keys: literals, kinds, paths; families.
    let t = lex(
        r#"Key::new("platform", ["nodes", n.as_str()]); Prefix::new("compute", ["orgs"]);
           Kind { keyspace: "storage", segment: "volumes" }; ("platform", ["settings", "tpm"]);
           Prefix::new("platform", ["raft"]); Key::new("keys", ["volumes", &u]); x == "platform";
           json!({"role": "compute", "number": 1}); ["images", "ops"];"#,
    );
    let fams: Vec<_> = literal_families(&t).into_iter().collect();
    assert_eq!(
        fams,
        [
            "compute",
            "keys/volumes",
            "platform/nodes",
            "platform/raft/",
            "platform/settings/tpm",
            "storage"
        ]
    );
    // Calls: paths, turbofish; not methods, not definitions.
    let t = lex("fn f() { keys::node(&n); get::<T>(s, &k); x.put(k); crate::a::b(1); g(); }");
    let c = calls(&t);
    assert_eq!(
        c,
        [
            vec!["keys".to_string(), "node".into()],
            vec!["get".into()],
            vec!["crate".into(), "a".into(), "b".into()],
            vec!["g".into()],
        ]
    );
    // Methods: plain and turbofish, on a constant or not.
    let t = lex("fn f() { VOLUMES.update::<View, _>(&st, n); x.put(k); K::at(1); x.len; }");
    let consts = BTreeMap::from([("VOLUMES".to_string(), BTreeSet::new())]);
    let called = [("update", true), ("put", false), ("at", false)];
    assert_eq!(
        method_calls(&t, &consts),
        called.map(|(m, on)| (m.to_string(), on))
    );
    // Makers: by what they return.
    let t = lex(
        "fn k(n: &Name) -> Result<Key, E> { x } fn p(n: &Name) -> (&'static str, [&str; 2]) { y } fn q() -> u8 { 1 }",
    );
    let makers: Vec<_> = functions(&t)
        .iter()
        .map(|f| (f.name.clone(), f.maker))
        .collect();
    assert_eq!(
        makers,
        [("k".into(), true), ("p".into(), true), ("q".into(), false)]
    );
    // Imports: nested, renamed.
    let t =
        lex("use torngat_members::{level, removal::{self, Removal}}; use crate::keys::node as nk;");
    let i = imports(&t);
    assert_eq!(i["level"], ["torngat_members", "level"]);
    assert_eq!(i["removal"], ["torngat_members", "removal"]);
    assert_eq!(i["nk"], ["crate", "keys", "node"]);
    // A char literal is not a lifetime; a lifetime does not eat the code after it.
    let t = lex("fn g<'a>(x: &'a str) { let c = '{'; store.put(k); }");
    assert_eq!(functions(&t).len(), 1);
    assert_eq!(store_calls(&t, &store_names(&t), &methods).len(), 1);
    // A store anywhere in a parameter's or a field's type; not a type that only holds the word.
    let t = lex(
        "fn h<'a, T: Tr>(a: &'a Store, b: Option<Arc<Store>>, c: &Mutex<torngat_store::Store>,
            d: Box<dyn Fn(&Store) -> u8>, e: StoreError, f: Map<K, V>, g: u8) {}
         struct W<'a> { kv: Arc<tokio::sync::RwLock<Store>>, n: &'a str }
         let x: Option<&Store> = None;",
    );
    let names = store_names(&t);
    for n in ["a", "b", "c", "d", "kv", "x"] {
        assert!(names.contains(n), "{n}: {names:?}");
    }
    for n in ["e", "f", "g", "n", "T"] {
        assert!(!names.contains(n), "{n}: {names:?}");
    }
    // Test functions under any attribute path, with or without arguments.
    for attr in [
        "test",
        "tokio::test",
        "tokio::test(flavor = \"multi_thread\", worker_threads = 2)",
        "cfg(test)",
        "cfg(all(test, feature = \"x\"))",
    ] {
        let (t, _) = strip_tests(&lex(&format!(
            "#[{attr}] fn t(store: &Store) {{ store.put(k); }} fn kept() {{}}"
        )));
        let names: Vec<_> = functions(&t).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["kept"], "{attr}");
    }
    for attr in [
        "cfg(not(test))",
        "attest",
        "my::test_helper",
        "cfg(feature = \"x\")",
    ] {
        let (t, _) = strip_tests(&lex(&format!("#[{attr}] fn t() {{}}")));
        assert_eq!(functions(&t).len(), 1, "{attr}");
    }
    // A test field whose type holds a comma ends at the comma after it.
    let (t, _) = strip_tests(&lex(
        "struct S { #[cfg(test)] f: Map<A, B>, g: u8 } fn after() {}",
    ));
    assert!(t.contains(&Tok::Ident("g".into())) && !t.contains(&Tok::Ident("A".into())));
    assert_eq!(functions(&t).len(), 1);
}

/// A file of the self-tests: in crate `krate`, module `module`.
fn file(path: &str, krate: &str, module: &str, src: &str) -> File {
    let (toks, _) = strip_tests(&lex(src));
    File::new(path.into(), krate.into(), module.into(), toks)
}

/// The scan across files: calls resolved by path, import and alias; methods and associated
/// functions counted by name; keys and writes carried up the calls.
#[test]
fn the_scan_follows_calls() {
    let methods = store_methods(
        "impl Store {
            pub async fn get(&self, key: &Key) -> R {}
            pub async fn put(&self, key: Key, v: V, p: Precondition) -> R {}
            pub fn id(&self) -> u64 {}
        }",
    );
    let files = [
        file(
            "crates/a/src/lib.rs",
            "torngat_a",
            "crate",
            r#"
            use crate::keys::node as nk;
            use torngat_b::write;
            const NETS: Kind = Kind { keyspace: "network", segment: "nets" };
            fn by_path(store: &Store) { store.get(&keys::node(n)); }
            fn by_alias(store: &Store) { store.get(&nk(n)); }
            fn by_method(store: &Store, x: &X) { store.get(&x.pool_key()); }
            fn by_type(store: &Store) { store.get(&Volume::key(u)); }
            fn on_const(s: &S) { NETS.create(s); }
            fn across(n: &Name) { write(n); keys::node(n); }
            fn keyless(store: &Store, k: &Key) { store.get(k); }
            fn no_key(store: &Store) { store.id(); }
            fn maker_only() -> Key { Key::new("ops", ["x"]) }
            "#,
        ),
        file(
            "crates/a/src/keys.rs",
            "torngat_a",
            "keys",
            r#"pub fn node(n: &str) -> Key { Key::new("platform", ["nodes", n]) }
               pub fn key(u: &U) -> Key { Key::new("images", ["x"]) }"#,
        ),
        file(
            "crates/a/src/kinds.rs",
            "torngat_a",
            "kinds",
            r#"
            impl X { fn pool_key(&self) -> Key { Key::new("storage", ["pools"]) } }
            impl Volume { fn key(u: &U) -> Key { Key::new("keys", ["volumes", u]) } }
            impl Kind { fn create(&self, store: &Store) { store.put(k, v, p); } }
            "#,
        ),
        file(
            "crates/b/src/lib.rs",
            "torngat_b",
            "crate",
            r#"pub fn write(n: &Name) { put_it(&key(n)); }
               fn key(n: &Name) -> Key { Key::new("compute", ["x"]) }
               fn put_it(store: &Store, k: &Key) { store.put(k, v, p); }"#,
        ),
    ];
    let sites = analyze(&files, &methods, &BTreeMap::new());
    let at = |f: &str, g: &str| {
        let s = sites
            .get(&(f.to_string(), g.to_string()))
            .unwrap_or_else(|| panic!("{f} {g}: no site; {:?}", sites.keys()));
        let fams: Vec<_> = s.families.iter().map(String::as_str).collect();
        (fams.join(" "), s.writes, s.keyed)
    };
    let a = "crates/a/src/lib.rs";
    assert_eq!(at(a, "by_path"), ("platform/nodes".into(), false, true));
    assert_eq!(at(a, "by_alias"), ("platform/nodes".into(), false, true));
    assert_eq!(at(a, "by_method"), ("storage".into(), false, true));
    assert_eq!(at(a, "by_type"), ("keys/volumes".into(), false, true));
    // A method of a key-naming constant: its keys, and its write.
    assert_eq!(at(a, "on_const"), ("network".into(), true, false));
    // Across crates: the write of the function called, and the key it makes for it.
    assert_eq!(at(a, "across"), ("platform/nodes".into(), true, false));
    assert_eq!(
        at("crates/b/src/lib.rs", "write"),
        ("compute".into(), true, false)
    );
    // A key from a parameter: keyed, with no key family.
    assert_eq!(at(a, "keyless"), (String::new(), false, true));
    assert_eq!(
        at("crates/b/src/lib.rs", "put_it"),
        (String::new(), true, true)
    );
    assert_eq!(at(a, "no_key"), (String::new(), false, false));
    assert!(!sites.contains_key(&(a.to_string(), "maker_only".to_string())));
}

/// A call of a function that reads a page of the prefix it is given touches keys, however it is
/// named: a list that hands it a prefix the scan cannot read is a keyless call of its own.
#[test]
fn a_read_of_a_page_is_a_call_that_touches_keys() {
    let (krate, a) = ("torngat_apiserver", "crates/apiserver/src/a.rs");
    let files = [
        file(
            a,
            krate,
            "a",
            r#"
            use crate::handlers::page;
            use crate::pages::{self, Found, rows as read_rows};
            fn by_path(st: &S, p: &Prefix) { pages::rows(st, p, None, 1); }
            fn by_alias(st: &S, p: &Prefix) { read_rows(st, p, None, 1); }
            fn by_type(st: &S, p: &Prefix) { Found::read(st, p, None, None, f); }
            fn by_whole_path(st: &S, p: &Prefix) { crate::pages::Found::read(st, p, None, None, f); }
            fn by_page(st: &S, p: &Prefix) { page(st, q, p, key); }
            fn named(st: &S) { pages::rows(st, &Prefix::new("iam", ["x"]), None, 1); }
            fn another(found: Found<T>) { found.page(); }
            "#,
        ),
        file(
            "crates/apiserver/src/pages.rs",
            krate,
            "pages",
            "pub fn rows(st: &S, prefix: &Prefix) {}",
        ),
        file(
            "crates/apiserver/src/handlers.rs",
            krate,
            "handlers",
            "pub fn page(st: &S, q: Q, prefix: &Prefix) { Found::read(st, prefix); }",
        ),
    ];
    let sites = analyze(&files, &BTreeMap::new(), &BTreeMap::new());
    let at = |f: &str, g: &str| {
        let s = sites.get(&(f.to_string(), g.to_string()));
        s.map(|s| (s.keyed, s.families.len()))
    };
    for keyless in ["by_path", "by_alias", "by_type", "by_whole_path", "by_page"] {
        assert_eq!(at(a, keyless), Some((true, 0)), "{keyless}");
    }
    let page = at("crates/apiserver/src/handlers.rs", "page");
    assert_eq!(page, Some((true, 0)));
    assert_eq!(at(a, "named"), Some((true, 1)));
    assert_eq!(at(a, "another"), None);
}

/// `iam` is told apart by whose key it is, and one that cannot be read is all of it: a serving
/// function that writes the platform's part is off the list of writes but for the keys named there
/// (#557), though the gate reads it whole, and one with a key the scan does not read is off every
/// list.
#[test]
fn an_iam_key_is_its_part_or_the_whole_keyspace() {
    let one = |src: &str| {
        let found: Vec<_> = literal_families(&lex(src)).into_iter().collect();
        assert_eq!(found.len(), 1, "{src}: {found:?}");
        found.concat()
    };
    for (src, want) in [
        (
            r#"Key::new("iam", ["orgs", o, "providers", n])"#,
            "iam/orgs",
        ),
        (r#"store_key("iam", &["gone", "orgs", o])"#, "iam/gone/orgs"),
        (
            r#"Key::new("iam", ["platform", "state"])"#,
            "iam/platform/state",
        ),
        (r#"Key::new("iam", ["platform", variable])"#, "iam/platform"),
        (r#"("iam", ["gone", "platform", x])"#, "iam/gone/platform"),
        (
            r#"Key::new("iam", ["emergency", "orgs", o])"#,
            "iam/emergency/orgs",
        ),
        (r#"Key::new("iam", ["emergency", variable])"#, "iam"),
        (r#"Key::new("iam", [variable])"#, "iam"),
        (r#"Key::new("iam", [variable, "orgs"])"#, "iam"),
        (r#"Key::new("iam", segments)"#, "iam"),
        (r#"Key::new("iam", ["gone", variable])"#, "iam"),
        (r#"Key::new("iam", ["other", "orgs"])"#, "iam"),
        (r#"Prefix::new("iam", [])"#, "iam"),
        // The scope that comes before it is not read.
        (r#"Kind { keyspace: "iam", segment: "providers" }"#, "iam"),
    ] {
        assert_eq!(one(src), want, "{src}");
    }
    let methods = store_methods(
        "impl Store { pub async fn put(&self, key: Key, v: V, p: Precondition) -> R {} }",
    );
    let path = "crates/a/src/lib.rs";
    let src = r#"fn state(s: &Store) { s.put(Key::new("iam", ["platform", "state"])); }
                 fn platform(s: &Store) { s.put(Key::new("iam", ["platform", variable])); }
                 fn any(s: &Store) { s.put(Key::new("iam", [variable])); }
                 fn ours(s: &Store) { s.put(Key::new("iam", ["orgs", o])); }"#;
    let files = [file(path, "torngat_a", "crate", src)];
    let sites = analyze(&files, &methods, &BTreeMap::new());
    // Read, written.
    for (function, listed) in [
        ("state", [true, true]),
        ("platform", [true, false]),
        ("any", [false, false]),
        ("ours", [true, true]),
    ] {
        let site = &sites[&(path.to_string(), function.to_string())];
        assert!(site.writes, "{function}");
        for fam in &site.families {
            // Of the API alone since #571: the serving program holds nothing of `iam`. By the key
            // itself, as the customers' write of `iam/orgs` leaves the platform's organization out.
            let pinned = [API_READS, API_WRITES].map(|l| l.contains(&fam.as_str()));
            assert_eq!(pinned, listed, "{function}: {fam}");
            let api = [Caller::Tenant, Caller::Platform];
            let held = [Caller::reads, Caller::writes]
                .map(|list| api.iter().any(|c| list(*c).holds_key(fam)));
            assert_eq!(held, listed, "{fam}");
            let seam = [&torngat_seam::SERVING_READS, &torngat_seam::SERVING_WRITES];
            assert_eq!(seam.map(|l| l.holds_prefix(fam)), [false; 2], "{fam}");
        }
        assert_eq!(site.families.len(), 1, "{function}");
    }
}

/// The roots of the scan: a crate's library, its main binary and each other binary, with their
/// module trees.
#[test]
fn the_scan_reads_every_root() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("store_sides_roots");
    let _ = std::fs::remove_dir_all(&dir);
    let src = dir.join("crates/k/src");
    for (path, text) in [
        ("lib.rs", "mod a;"),
        ("a.rs", "fn fa() {}"),
        // A binary's `mod helper;` is beside it; cargo also takes `bin/helper.rs` for a binary.
        ("bin/one.rs", "mod helper; fn main() {}"),
        ("bin/helper.rs", "fn fh() {}"),
        ("bin/two/main.rs", "mod inner; fn main() {}"),
        ("bin/two/inner.rs", "fn fi() {}"),
    ] {
        let p = src.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let mut found: Vec<_> = read_files(&dir)
        .into_iter()
        .map(|f| (f.path, f.krate, f.module))
        .collect();
    found.sort();
    let want = [
        ("crates/k/src/a.rs", "torngat_k", "a"),
        (
            "crates/k/src/bin/helper.rs",
            "torngat_k/bin/helper",
            "crate",
        ),
        ("crates/k/src/bin/helper.rs", "torngat_k/bin/one", "helper"),
        ("crates/k/src/bin/one.rs", "torngat_k/bin/one", "crate"),
        (
            "crates/k/src/bin/two/inner.rs",
            "torngat_k/bin/two",
            "inner",
        ),
        ("crates/k/src/bin/two/main.rs", "torngat_k/bin/two", "crate"),
        ("crates/k/src/lib.rs", "torngat_k", "crate"),
    ]
    .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()));
    assert_eq!(found, want);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Spec test 4, H12 (#144 S2-5c, S2-5d): the methods of the seam's `Operations` service are exactly
/// the operations on the wire, each one of [`OPERATIONS`] (`Join.*` stands for the join's five,
/// `Members.*` for the six on member records); `Node.ProveBoot` is the only call of the seam's
/// `Relay` service (asked the other way, #144 S2-6b); and what [`OPERATIONS`] has that the wire
/// does not is exactly the list below (none since S2-6b), each with the step that adds it. The names on the wire are
/// `crates/proto/tests/seam_protocol.rs`'s pinned list, which also refuses a call that names
/// voters, learners, the lead or a snapshot.
#[test]
fn the_list_of_operations_is_pinned() {
    const ON_THE_WIRE: &[&str] = &[
        "Volume.DestroyKey",
        "Node.RenewalToken",
        "Node.Remove",
        "Node.RenewCertificate",
        "Member.FirstCertificates",
        "Join.FileKey",
        "Join.Begin",
        "Join.Finish",
        "Join.Resume",
        "Join.RenewWithToken",
        "Server.Certificate",
        "Volume.Key",
        "Backup.Make",
        "Members.Create",
        "Members.MarkRemoving",
        "Members.Renew",
        "Members.SetAddress",
        "Members.MakeController",
        "Members.EndWait",
        "AdminKeys.Replace",
        "Level.Hold",
        "Project.End",
        "Uid.New",
        "Scheduler.State",
        "Provider.SealSecret",
        "Provider.OpenSecret",
        "Quota.Use",
    ];
    /// On the wire in a service of its own, asked the other way (the controller program asks, the
    /// serving program answers), and that service's call (#144 S2-6b).
    const ASKED_THE_OTHER_WAY: &[(&str, &str, &str)] = &[("Node.ProveBoot", "Relay", "ProveBoot")];
    /// Not on the wire yet, and the step that puts each there.
    const NOT_YET: &[(&str, &str)] = &[];
    let proto = std::fs::read_to_string(root().join("crates/proto/proto/seam.proto")).unwrap();
    let rpcs_of = |service: &str| -> Vec<String> {
        let start = proto.find(&format!("service {service} {{")).unwrap();
        let body = &proto[start..start + proto[start..].find("\n}").unwrap()];
        body.lines()
            .filter_map(|l| l.trim().strip_prefix("rpc "))
            .map(|l| l.split('(').next().unwrap().to_owned())
            .collect()
    };
    let wire: Vec<String> = ON_THE_WIRE.iter().map(|o| o.replace('.', "")).collect();
    assert_eq!(rpcs_of("Operations"), wire);
    for (_, service, rpc) in ASKED_THE_OTHER_WAY {
        assert_eq!(rpcs_of(service), [*rpc], "{service}");
    }
    let entry = |op: &str| {
        OPERATIONS
            .iter()
            .find(|e| **e == op || e.strip_suffix('*').is_some_and(|p| op.starts_with(p)))
            .copied()
    };
    for op in ON_THE_WIRE {
        assert!(entry(op).is_some(), "{op} is no entry of OPERATIONS");
    }
    let off: Vec<&str> = OPERATIONS
        .iter()
        .copied()
        .filter(|e| {
            !ON_THE_WIRE
                .iter()
                .chain(ASKED_THE_OTHER_WAY.iter().map(|(op, _, _)| op))
                .any(|op| entry(op) == Some(*e))
        })
        .collect();
    assert_eq!(off, NOT_YET.iter().map(|(op, _)| *op).collect::<Vec<_>>());
}

/// Where a production file holds one of the names no organization can have, but as the keyspace of
/// a key: the file, the name, how often, and what it is there. None is an organization's name.
const RESERVED_WORDS: &[(&str, &str, usize, &str)] = &[
    (
        "api/src/iam.rs",
        "platform",
        2,
        "the node a role is on, in its text; the kind of a custom role's owner",
    ),
    ("api/src/name.rs", "platform", 1, "the platform's path"),
    (
        "api/src/schema.rs",
        "default",
        1,
        "a keyword of a schema, which is not told",
    ),
    (
        "crates/apiserver/src/describe.rs",
        "platform",
        1,
        "the scope a call is on, in the API's description",
    ),
    ("api/src/tenancy.rs", "platform", 1, "the list itself"),
    ("api/src/tenancy.rs", "torngat", 1, "the list itself"),
    ("api/src/tenancy.rs", "default", 1, "the list itself"),
    (
        "api/src/view.rs",
        "platform",
        1,
        "who acted with an administrator's key, in an answer",
    ),
    (
        "api/src/view/samples.rs",
        "platform",
        2,
        "who made an account or its key with an administrator's key, for tests",
    ),
    (
        "api/src/view/samples.rs",
        "torngat",
        1,
        "an audience, for tests",
    ),
    (
        "crates/agent/src/router.rs",
        "default",
        2,
        "the default route",
    ),
    ("crates/apiserver/src/crud.rs", "platform", 1, "a keyspace"),
    (
        "crates/apiserver/src/load.rs",
        "platform",
        1,
        "a part of `iam`",
    ),
    (
        "crates/apiserver/src/platform/identity_providers.rs",
        "platform",
        3,
        "a part of `iam`",
    ),
    (
        "crates/apiserver/src/platform/state.rs",
        "platform",
        1,
        "a part of `iam`",
    ),
    (
        "crates/apiserver/src/role_bindings.rs",
        "platform",
        1,
        "who gave a role with an administrator's key, in an answer",
    ),
    ("crates/cli/src/main.rs", "torngat", 1, "the command"),
    (
        "crates/cli/src/output.rs",
        "platform",
        1,
        "what is in no project, in a table",
    ),
    (
        "crates/cli/src/provider.rs",
        "platform",
        2,
        "the option `--platform`, by its name",
    ),
    (
        "crates/cli/src/quota.rs",
        "default",
        1,
        "a limit of a quota that is the default",
    ),
    (
        "crates/controller/src/keys.rs",
        "platform",
        2,
        "the platform's own key",
    ),
    (
        "crates/controller/src/volume_keys.rs",
        "platform",
        1,
        "the platform's own key",
    ),
    ("crates/fetch/src/lib.rs", "torngat", 1, "the user agent"),
    (
        "crates/iam/src/lib.rs",
        "platform",
        1,
        "the platform's scope, in its text",
    ),
    (
        "crates/iam/src/person.rs",
        "platform",
        1,
        "whose person it is, in their text",
    ),
    (
        "crates/iam/src/session.rs",
        "platform",
        2,
        "the paths of the sessions of the platform's own people, and of their count",
    ),
    ("crates/pki/src/lib.rs", "platform", 3, "a keyspace"),
    ("crates/seam/src/ledger.rs", "platform", 1, "a keyspace"),
    ("crates/seam/src/record.rs", "platform", 1, "its scope"),
    (
        "crates/pki/src/lib.rs",
        "torngat",
        1,
        "the root of the DNS names",
    ),
    ("crates/store/src/lib.rs", "torngat", 1, "the Raft group"),
    (
        "crates/torngatd/src/agent_side.rs",
        "platform",
        1,
        "the command of the operators' program",
    ),
    (
        "crates/torngatd/src/seam_sockets.rs",
        "platform",
        1,
        "the directory of the operators' program's socket",
    ),
    (
        "crates/torngatd/src/backup.rs",
        "platform",
        2,
        "the same two paths, of which a restore takes nothing",
    ),
    (
        "crates/torngatd/src/recover.rs",
        "platform",
        1,
        "the platform's own key",
    ),
];

/// The names no organization can have ([`RESERVED_ORGANIZATION_NAMES`]) among the tokens `t`, but where one is the keyspace of a key
/// (`Key::new("platform", ..)`, `Prefix::new(..)`, `store_key(..)`, `keyspace: "platform"`).
fn reserved_words(t: &[Tok]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (i, tok) in t.iter().enumerate() {
        let Tok::Str(s) = tok else { continue };
        let Some(word) = RESERVED_ORGANIZATION_NAMES.into_iter().find(|w| w == s) else {
            continue;
        };
        let before = |n: usize| i.checked_sub(n).and_then(|k| t.get(k));
        let new = is_ident(before(2), "new")
            && (is_ident(before(5), "Key") || is_ident(before(5), "Prefix"));
        let call = is_punct(before(1), '(') && (new || is_ident(before(2), "store_key"));
        let field = is_punct(before(1), ':') && is_ident(before(2), "keyspace");
        if !call && !field {
            out.push(word);
        }
    }
    out
}

/// The code that may name an organization by a reserved name, in the form of [`RESERVED_WORDS`]: the
/// name of the platform's own organization (#553), which the list of reserved names reads too. Who
/// reads that name: [`READS_THE_SYSTEM_ORGANIZATION_S_NAME`].
const NAMES_AN_ORGANIZATION: &[(&str, &str, usize, &str)] = &[(
    "api/src/tenancy.rs",
    "system",
    1,
    "the platform's own organization, `SYSTEM_ORGANIZATION`",
)];

/// Each function that reads the name of the platform's own organization (`SYSTEM_ORGANIZATION`), or
/// calls the one that refuses something for it. A new one is one more thing in which that
/// organization is not like any other: it is said in docs/SECURITY-NOTES.md (tenancy).
const READS_THE_SYSTEM_ORGANIZATION_S_NAME: &[(&str, &str)] = &[
    // It lets nobody in or out, no organization says so of it, and nobody switches to it or from it.
    ("api/src/external.rs", "two_customers"),
    ("api/src/tenancy.rs", "is_on_operators_side"),
    ("crates/apiserver/src/auth.rs", "asked_of"),
    ("crates/apiserver/src/auth.rs", "credential"),
    ("crates/apiserver/src/auth.rs", "is_a_customer_s"),
    ("crates/apiserver/src/auth/passkey.rs", "let_in"),
    ("crates/apiserver/src/identity_providers.rs", "new_provider"),
    // It has no local users: none is made or named in it, and no session is one's (below, of
    // `torngat-iam`).
    ("crates/apiserver/src/local_users.rs", "refuse_without"),
    // Support asks a customer: in this one the administrator's key does everything (#552).
    (
        "crates/apiserver/src/platform/access_requests.rs",
        "asked_of",
    ),
    ("crates/apiserver/src/platform/super_admin_codes.rs", "make"),
    ("crates/apiserver/src/routes.rs", "of_organization"),
    ("crates/apiserver/src/tenancy/delete.rs", "delete"),
    (
        "crates/apiserver/src/tenancy/platform.rs",
        "ensure_platform_organization",
    ),
    (
        "crates/apiserver/src/tenancy/platform.rs",
        "refuse_for_the_platform_s",
    ),
    ("crates/cli/src/http.rs", "customer_in"),
    ("crates/cli/src/login.rs", "refuse_the_platform_s"),
    // Whose API is asked who the caller is.
    ("crates/cli/src/session.rs", "whoami"),
    ("crates/controller/src/local_channel.rs", "of"),
    ("crates/iam/src/decide.rs", "outside_of"),
    ("crates/iam/src/session.rs", "is_local_whole_or_not"),
    // The load tool, which is in no release: where it asks, and with whose key.
    ("crates/loadtest/src/api.rs", "needs_a_key"),
    ("crates/loadtest/src/api.rs", "side"),
    (
        "crates/seam/src/operations/volume.rs",
        "is_a_platform_volume_s",
    ),
    ("crates/seam/src/project_key.rs", "is_a_system_project_s"),
    // It has no limit, and is given none (docs/SECURITY-NOTES.md, quotas).
    ("crates/seam/src/quotas.rs", "is_the_platform_s"),
];

/// No organization has a right of its own, nor is one treated by its name (#553): the reserved
/// names are asked for in one place, by the function that writes an organization, and no other
/// production code holds one of them as a name. A new row in [`RESERVED_WORDS`] says what the word
/// is; an organization's name goes in [`NAMES_AN_ORGANIZATION`]. A name that is put together, or read
/// from a file, is not seen.
#[test]
fn no_code_treats_an_organization_by_its_name() {
    let see = |src: &str| reserved_words(&strip_tests(&lex(src)).0);
    assert_eq!(see(r#"if org.as_str() == "platform" {}"#), ["platform"]);
    assert_eq!(see(r#"match o { "default" | "system" => 1 }"#).len(), 2);
    assert_eq!(see(r#"Name::new("torngat")"#), ["torngat"]);
    let keys = r#"torngat_store::Key::new("platform", ["a"]); Kind { keyspace: "platform" }"#;
    assert!(see(keys).is_empty());

    let files = production_files();
    let mut words = BTreeMap::new();
    let (mut asking, mut reading) = (Vec::new(), Vec::new());
    for (path, toks) in &files {
        for word in reserved_words(toks) {
            *words.entry((path.as_str(), word)).or_insert(0) += 1;
        }
        let list = |t: &&Tok| is_ident(Some(t), "RESERVED_ORGANIZATION_NAMES");
        reading.extend(toks.iter().filter(list).map(|_| path.as_str()));
        let check = |t: &Tok| is_ident(Some(t), "validate_organization_name");
        let asks = |f: &Func| toks[f.body.0..f.body.1].iter().any(check);
        asking.extend(functions(toks).into_iter().filter(asks).map(|f| f.name));
    }
    assert_eq!(asking, ["create_organization_as"]);
    // The list itself, and the check that reads it.
    assert_eq!(reading, ["api/src/tenancy.rs"; 2]);
    let listed = RESERVED_WORDS
        .iter()
        .chain(NAMES_AN_ORGANIZATION)
        .map(|(f, w, n, _)| ((*f, *w), *n));
    assert_eq!(words, listed.collect());
}

/// The functions of the controller and of the seam that decode JSON and name one of the kinds whose
/// record is what its key says, or a type that can be one, and what each decodes instead.
const DECODES_BESIDE_A_SCOPED_RECORD: &[&str] = &[
    "crates/controller/src/images.rs images_once", // nodes
    "crates/controller/src/membership.rs read",    // nodes
    "crates/controller/src/node_index.rs decode",  // the platform's kinds (`own` below)
    "crates/controller/src/node_index.rs instance_row", // the node one that does not decode names
    "crates/controller/src/volume_keys.rs destroy_if_gone", // a key record
    "crates/seam/src/on_node.rs on_node",          // a node
    "crates/seam/src/operations/volume.rs destroy_between", // a key record
];

/// An instance, a volume, an image or a network is decoded with its key (#571), so that what the record
/// says of its scope and its name decides nothing. A function that decodes JSON and names one of them,
/// or is generic over what it decodes, is listed with the reason, or fails here. Not seen: a type that
/// is told to the decode by nothing in the function, such as a field's.
#[test]
fn every_scoped_record_is_decoded_with_its_key() {
    const KINDS: [&str; 5] = ["Instance", "Volume", "Image", "Network", "DeserializeOwned"];
    const DECODES: [&str; 4] = ["from_slice", "from_value", "from_str", "from_reader"];
    let any = |t: &[Tok], of: &[&str]| t.iter().any(|t| of.iter().any(|w| is_ident(Some(t), w)));
    let see = |toks: &[Tok]| -> Vec<String> {
        let beside = |f: &Func| {
            any(&toks[f.body.0..f.body.1], &DECODES) && any(&toks[f.sig..f.body.1], &KINDS)
        };
        functions(toks)
            .into_iter()
            .filter(beside)
            .map(|f| f.name)
            .collect()
    };
    // `decode::<Volume>(b)`: a decode of its own, without the key.
    let own = |t: &[Tok]| {
        t.windows(5).any(|w| {
            is_ident(w.first(), "decode") && is_punct(w.get(3), '<') && any(&w[4..], &KINDS)
        })
    };
    assert!(own(&lex("decode::<Volume>(b)")) && !own(&lex("Volume::decode(k, b)")));
    let src = "fn a() { from_slice::<Volume>(b) } fn b(v: &Image) { let n: Node = from_slice(b); }
        fn c<T: DeserializeOwned>() -> T { from_slice(b) } fn d() { Volume::decode(k, b) }
        fn e() -> Node { from_slice(b) }";
    assert_eq!(see(&lex(src)), ["a", "b", "c"]);

    let mut found = Vec::new();
    for (path, toks) in &production_files() {
        let ours = ["crates/controller/src/", "crates/seam/src/"];
        if ours.iter().any(|p| path.starts_with(p)) && path != "crates/seam/src/record.rs" {
            assert!(!own(toks), "{path}");
            found.extend(see(toks).iter().map(|f| format!("{path} {f}")));
        }
    }
    found.sort();
    assert_eq!(found, DECODES_BESIDE_A_SCOPED_RECORD);
}

/// The platform's own organization differs from any other only where the list says (#553).
#[test]
fn only_these_places_read_the_platform_organization_s_name() {
    const NAMES: [&str; 4] = [
        "SYSTEM_ORGANIZATION",
        "refuse_for_the_platform_s",
        "is_on_operators_side",
        "of_organization",
    ];
    let mut found = Vec::new();
    // Beside the functions, only a `use`, the constant and the list of reserved names hold it.
    let mut outside = BTreeMap::new();
    for (path, toks) in &production_files() {
        let named = |t: &[Tok]| {
            let one = |t: &Tok| NAMES.iter().any(|n| is_ident(Some(t), n));
            t.iter().filter(|t| one(t)).count()
        };
        let mut inside = 0;
        for f in functions(toks) {
            let n = named(&toks[f.body.0..f.body.1]);
            // Its own name is before its body.
            inside += n + usize::from(NAMES.contains(&f.name.as_str()));
            if n > 0 || NAMES.contains(&f.name.as_str()) {
                found.push((path.clone(), f.name));
            }
        }
        let rest = named(toks) - inside;
        if rest > 0 {
            outside.insert(path.clone(), rest);
        }
    }
    found.sort();
    let listed = READS_THE_SYSTEM_ORGANIZATION_S_NAME
        .iter()
        .map(|(p, f)| ((*p).to_owned(), (*f).to_owned()));
    assert_eq!(found, listed.collect::<Vec<_>>());
    let outside: Vec<_> = outside.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    assert_eq!(
        outside,
        [
            ("api/src/external.rs", 1),
            ("api/src/tenancy.rs", 2),
            ("crates/apiserver/src/identity_providers.rs", 1),
            ("crates/apiserver/src/local_users.rs", 1),
            ("crates/apiserver/src/platform/access_requests.rs", 1),
            ("crates/apiserver/src/platform/super_admin_codes.rs", 1),
            ("crates/apiserver/src/tenancy.rs", 1),
            ("crates/apiserver/src/tenancy/delete.rs", 1),
            ("crates/apiserver/src/tenancy/platform.rs", 1),
            ("crates/iam/src/decide.rs", 1),
            ("crates/iam/src/session.rs", 1),
            ("crates/loadtest/src/api.rs", 1),
            ("crates/seam/src/operations/volume.rs", 1),
            ("crates/seam/src/project_key.rs", 2),
            ("crates/seam/src/quotas.rs", 1),
        ]
    );
}

/// The production code of every crate and of `api/`, by file: the scan's files, and the two crates
/// it leaves out.
fn production_files() -> Vec<(String, Vec<Tok>)> {
    let mut files: Vec<(String, Vec<Tok>)> = read_files(&root())
        .into_iter()
        .map(|f| (f.path, f.toks))
        .collect();
    for dir in ["api/src", "crates/store/src"] {
        let mut todo = vec![root().join(dir)];
        while let Some(p) = todo.pop() {
            if p.ends_with("tests") || p.ends_with("tests.rs") {
                continue;
            }
            if p.is_dir() {
                todo.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            } else if p.extension().is_some_and(|x| x == "rs") {
                let path = p.strip_prefix(root()).unwrap().to_string_lossy();
                let src = std::fs::read_to_string(&p).unwrap();
                files.push((path.into_owned(), strip_tests(&lex(&src)).0));
            }
        }
    }
    files
}
