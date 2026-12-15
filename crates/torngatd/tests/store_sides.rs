//! Which of the controller's three programs makes each store call, and which keys each touches
//! (#144 step 2, S2-1; docs/ARCHITECTURE.md, "The controller's three programs").
//!
//! Today one program, `torngatd controller`, holds the store and makes every store call. Step 2
//! splits it: the store and the keys stay in the controller program; the API, the control and
//! join endpoints and the node index go to the serving program (`torngatd serve`); the leader's
//! passes over resources go to the scheduling program (`torngatd schedule`). The two new programs
//! will reach the store only through the controller program, each under a list of the key
//! prefixes it may read and write, and the keys only through named operations.
//!
//! This file is the map for that split, kept true by the code itself:
//! - every function outside `crates/store` that calls the store, or names a store key, has a side
//!   ([`SIDES`], [`FUNCTIONS`]); a new one fails `every_store_call_site_has_a_side`;
//! - the key prefixes the serving and the scheduling sides read and write are pinned
//!   ([`SERVING_READS`] and the three others); a change fails
//!   `the_key_prefixes_of_each_side_are_pinned`.
//!
//! It is a scan of text, not of types. What it reads: the production code of every crate under
//! `crates/` but the store (the module tree from each crate's root, without any item under a
//! `#[cfg(..)]` that names `test`, `#[test]` or `#[tokio::test]`). A **store call** is a call of a
//! method of `torngat_store::Store` on a name bound to a store in that file (`store`, a parameter
//! or field typed `Store`, a `let` that clones one), or `torngat_store::applied_rows`,
//! `torngat_store::lock`, `Store::open`. A **key name** is a string literal of a keyspace that
//! opens a call or a tuple, followed by its segments (`Key::new("platform", ["nodes", ..])`,
//! `("platform", ["bootchecks", ..])`,
//! `keyspace: "platform", segment: "nodes"`), or a constant or a key-making function (one that
//! returns a `Key`, a `Prefix` or a path of `&str`) that holds one. A function that makes a key
//! and touches no store is not a site; the site is the function that uses the key. A function's
//! keys are those it names, and those of the key-making functions it calls; it **writes** if it
//! calls a method of the store that takes a precondition or a transaction (a conditional write),
//! or calls a function that writes. The store's methods are read from its source.
//!
//! What it misses, said plainly: a call through a method (`x.f()`) is not followed, but for a
//! method of a constant that names a key (`NETWORKS.create(..)`: the functions of that name in
//! the crate), so a key made or a write done behind a method counts only where the store is
//! called; a key put into a value (a transaction) by a function that does not write counts as
//! read only (`platform/bootchecks`, deleted with a node by the API); a store reached
//! under another name than those above; a key passed as a value from a function of one side to a
//! function of another counts for the side that names it. Keys are told apart by keyspace, and by
//! their first segment in `platform` and `keys` (their second in `platform/settings` and
//! `platform/raft`); a prefix read whole shows as `platform/raft/`. A function that writes counts
//! every key it names as written, also those it only reads or puts in a condition.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// The program that makes a call once the controller is split (docs/ARCHITECTURE.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// `torngatd controller`: its own work (Raft, membership, the keys' housekeeping, the
    /// offline commands' controller half).
    Controller,
    /// `torngatd controller`, as one of its named operations, asked by the serving program
    /// (one of [`OPERATIONS`]).
    Op(&'static str),
    /// `torngatd serve`.
    Serving,
    /// `torngatd schedule`.
    Scheduling,
}

use Side::{Controller, Op, Scheduling, Serving};

/// The named operations of the controller program, by the spec of step 2 (5.3, part 3). A side
/// [`Op`] names one of these.
const OPERATIONS: &[&str] = &[
    "AdminKeys.Replace",
    "Backup.Make",
    "Join.*",
    "Level.Hold",
    "Member.FirstCertificates",
    "Members.*",
    "Node.ProveBoot",
    "Node.RenewCertificate",
    "Server.Certificate",
    "Volume.Key",
];

/// The side of every function of the files under each path; the longest path that matches wins.
/// A file under no path lists each of its functions in [`FUNCTIONS`].
const SIDES: &[(&str, &[Side])] = &[
    ("crates/apiserver/src/", &[Serving]),
    ("crates/members/src/", &[Controller]),
    ("crates/peer/src/", &[Controller]),
    ("crates/torngatd/src/", &[Controller]),
    ("crates/torngatd/src/standby_api.rs", &[Serving]),
    ("crates/controller/src/boot.rs", &[Controller]),
    ("crates/controller/src/controller_keys.rs", &[Controller]),
    ("crates/controller/src/deletes.rs", &[Scheduling]),
    ("crates/controller/src/disks.rs", &[Scheduling]),
    ("crates/controller/src/images.rs", &[Scheduling]),
    ("crates/controller/src/interfaces.rs", &[Scheduling]),
    ("crates/controller/src/join.rs", &[Op("Join.*")]),
    ("crates/controller/src/level.rs", &[Controller]),
    ("crates/controller/src/member_certs.rs", &[Controller]),
    ("crates/controller/src/membership.rs", &[Controller]),
    ("crates/controller/src/node_index", &[Serving]),
    ("crates/controller/src/node_refs.rs", &[Scheduling]),
    ("crates/controller/src/ops.rs", &[Scheduling]),
    ("crates/controller/src/reachability.rs", &[Scheduling]),
    ("crates/controller/src/removals.rs", &[Scheduling]),
    ("crates/controller/src/scheduler.rs", &[Scheduling]),
    ("crates/controller/src/service.rs", &[Serving]),
    ("crates/controller/src/storage.rs", &[Scheduling]),
    ("crates/controller/src/sync_", &[Serving]),
    ("crates/controller/src/tpm_roots.rs", &[Controller]),
    ("crates/controller/src/volume_keys.rs", &[Op("Volume.Key")]),
];

/// Functions whose side is not their path's: (file, function, sides). Functions of one name in
/// one file are one entry.
const FUNCTIONS: &[(&str, &str, &[Side])] = &[
    // The API: the writes the spec makes operations of the controller program.
    (
        "crates/apiserver/src/admin_keys.rs",
        "replace",
        &[Op("AdminKeys.Replace")],
    ),
    (
        "crates/apiserver/src/members.rs",
        "follow_roles",
        &[Op("Members.*")],
    ),
    (
        "crates/apiserver/src/members.rs",
        "renew",
        &[Op("Members.*")],
    ),
    // The controller's round: the passes that stay with the keys and the resource passes.
    (
        "crates/controller/src/lib.rs",
        "round",
        &[Controller, Scheduling],
    ),
    (
        "crates/controller/src/lib.rs",
        "scheduler_tick",
        &[Controller, Scheduling],
    ),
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
    (
        "crates/controller/src/identity.rs",
        "identity_record",
        &[Serving, Op("Join.*")],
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
    // keys whose volume is gone are the controller program's. Two are called from elsewhere and
    // touch `keys/volumes` (the spec's lists give neither client `keys/`): the last step of a
    // volume's deletion, in the report handler, destroys its key; the placement of a volume reads
    // whether its key was destroyed.
    (
        "crates/controller/src/volume_keys.rs",
        "destroy",
        &[Serving],
    ),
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
        &[Scheduling],
    ),
    (
        "crates/controller/src/volume_keys.rs",
        "load_platform_key",
        &[Controller],
    ),
    // The members crate is a library: each function has its callers' sides.
    (
        "crates/members/src/admit.rs",
        "admissible",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/admit.rs",
        "controller_checks",
        &[Serving, Controller],
    ),
    ("crates/members/src/admit.rs", "get", &[Serving, Controller]),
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
        "mark",
        &[Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/cleared.rs",
        "report_time",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/level.rs",
        "read",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/level.rs",
        "set_hold",
        &[Op("Level.Hold")],
    ),
    (
        "crates/members/src/lib.rs",
        "cleared",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "counter",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "create",
        &[Controller, Op("Members.*")],
    ),
    (
        "crates/members/src/lib.rs",
        "current",
        &[Serving, Controller],
    ),
    ("crates/members/src/lib.rs", "first", &[Serving, Controller]),
    (
        "crates/members/src/lib.rs",
        "from_rows",
        &[Serving, Controller],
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
    ("crates/members/src/lib.rs", "read", &[Serving, Controller]),
    (
        "crates/members/src/lib.rs",
        "readable",
        &[Serving, Controller],
    ),
    (
        "crates/members/src/lib.rs",
        "set_address",
        &[Op("Members.*")],
    ),
    (
        "crates/members/src/removal.rs",
        "change",
        &[Serving, Scheduling],
    ),
    // The backup is an operation; the restore is an offline command's controller half.
    (
        "crates/torngatd/src/backup.rs",
        "make",
        &[Op("Backup.Make")],
    ),
];

// The lists below are what the code does today, not what the seam will allow: where they differ
// from the lists of the spec of step 2 (5.3), docs/ARCHITECTURE.md says how, and the PR that
// moves the calls decides. In short: the serving program reads `platform/raft/` whole (the
// member roster's read, peer key pins and the recovery record included); it reads and writes
// `keys/volumes` (a volume's deletion destroys its key) and writes `platform/nodeidentities`
// (a renewal token; a node's deletion). The scheduling program reads `keys/volumes` (whether a
// volume's key was destroyed) and writes `platform/providernetworks` (address allocations).
// `platform/volumetypes` in SCHEDULING_WRITES is the scan's over-count (read only, in functions
// that write); `platform/bootchecks`, deleted with a node, is missing from SERVING_WRITES (the
// key goes into the transaction through a function that does not write).

/// What the serving program reads today (keys named in its functions).
const SERVING_READS: &[&str] = &[
    "compute",
    "images",
    "keys/volumes",
    "network",
    "ops",
    "platform/bootchecks",
    "platform/hostnetworks",
    "platform/jointokens",
    "platform/nodeidentities",
    "platform/noderegistrations",
    "platform/nodes",
    "platform/providernetworks",
    "platform/raft/",
    "platform/raft/cleared",
    "platform/raft/first",
    "platform/raft/members",
    "platform/raft/nextid",
    "platform/raft/peerkeys",
    "platform/roleremovals",
    "platform/settings/adminkeys",
    "platform/settings/boot",
    "platform/settings/images",
    "platform/settings/level",
    "platform/settings/newnodes",
    "platform/settings/nodestreams",
    "platform/settings/tpm",
    "platform/storagepools",
    "platform/synchistory",
    "platform/volumetypes",
    "storage",
];
/// What the serving program writes today (keys named in its functions that write).
const SERVING_WRITES: &[&str] = &[
    "compute",
    "images",
    "keys/volumes",
    "network",
    "ops",
    "platform/hostnetworks",
    "platform/jointokens",
    "platform/nodeidentities",
    "platform/noderegistrations",
    "platform/nodes",
    "platform/providernetworks",
    "platform/roleremovals",
    "platform/settings/boot",
    "platform/settings/images",
    "platform/settings/newnodes",
    "platform/settings/nodestreams",
    "platform/settings/tpm",
    "platform/storagepools",
    "platform/synchistory",
    "platform/volumetypes",
    "storage",
];
/// What the scheduling program reads today.
const SCHEDULING_READS: &[&str] = &[
    "compute",
    "images",
    "keys/volumes",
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
    "platform/providernetworks",
    "platform/roleremovals",
    "platform/storagepools",
    "platform/volumetypes",
    "storage",
];

const KEYSPACES: &[&str] = &[
    "compute", "images", "keys", "network", "ops", "platform", "storage",
];

/// The methods of `torngat_store::Store`, read from its source (the `pub` functions of `impl
/// Store` outside test code), each with whether it writes: whether it takes a `Precondition` or a
/// `Transaction`. Read rather than listed, so that a method added to the store is seen at once
/// (and so that this file names none of the methods other tests keep to listed files).
fn store_methods(src: &str) -> BTreeMap<String, bool> {
    let (t, _) = strip_tests(&lex(src));
    let at = (0..t.len())
        .find(|&i| {
            is_ident(t.get(i), "impl")
                && is_ident(t.get(i + 1), "Store")
                && is_punct(t.get(i + 2), '{')
        })
        .expect("impl Store");
    let end = close(&t, at + 2);
    let mut out = BTreeMap::new();
    let mut i = at + 3;
    while i < end {
        if is_punct(t.get(i), '{') {
            // A function's body: nothing in it is a method of the store.
            i = close(&t, i) + 1;
            continue;
        }
        let k = if is_ident(t.get(i + 1), "async") {
            i + 2
        } else {
            i + 1
        };
        if let (true, true, Some(Tok::Ident(name)), true) = (
            is_ident(t.get(i), "pub"),
            is_ident(t.get(k), "fn"),
            t.get(k + 1),
            is_punct(t.get(k + 2), '('),
        ) {
            let params = &t[k + 2..close(&t, k + 2)];
            let writes = params
                .iter()
                .any(|x| is_ident(Some(x), "Precondition") || is_ident(Some(x), "Transaction"));
            out.insert(name.clone(), writes);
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
    let mut k = i;
    while k < t.len() {
        match &t[k] {
            Tok::Punct(';') => return k + 1,
            Tok::Punct(',') if !declaration => return k + 1,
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
    let test_fn = a.last() == Some(&Tok::Ident("test".into()))
        && (a.len() == 1 || is_punct(a.get(a.len().wrapping_sub(2)), ':'));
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
    /// The tokens of its body, `{` and `}` included.
    body: (usize, usize),
    /// Returns a key, a prefix or a path of `&str`.
    maker: bool,
}

fn functions(t: &[Tok]) -> Vec<Func> {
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
            body: (open, close(t, open)),
            maker,
        });
    }
    out
}

/// The family of a key: its keyspace, and in `platform` and `keys` its first segment (and its
/// second in `platform/settings` and `platform/raft`); a prefix of fewer segments ends in `/`.
fn family(ks: &str, segs: &[&str]) -> String {
    if ks != "platform" && ks != "keys" {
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
        let called = is_punct(t.get(i + 1), '(')
            || (is_punct(t.get(i + 1), ':')
                && is_punct(t.get(i + 2), ':')
                && is_punct(t.get(i + 3), '<'));
        if !called || is_punct(t.get(i + 1), ':') && !turbofish_call(t, i + 3) {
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

/// The methods called on a constant of `consts` in `t` (`NETWORKS.create(..)`).
fn const_methods(t: &[Tok], consts: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        let (Some(Tok::Ident(c)), true, Some(Tok::Ident(m)), true) = (
            t.get(i),
            is_punct(t.get(i + 1), '.'),
            t.get(i + 2),
            is_punct(t.get(i + 3), '('),
        ) else {
            continue;
        };
        if consts.contains_key(c) {
            out.push(m.clone());
        }
    }
    out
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
    let mut names: BTreeSet<String> = ["store".to_string()].into();
    for i in 0..t.len() {
        let Some(Tok::Ident(x)) = t.get(i) else {
            continue;
        };
        if !is_punct(t.get(i + 1), ':')
            || is_punct(t.get(i + 2), ':')
            || (i > 0 && is_punct(t.get(i - 1), ':'))
        {
            continue;
        }
        let mut k = i + 2;
        for skip in ["&", "mut", "Arc", "<", "torngat_store", ":", ":"] {
            let here = match t.get(k) {
                Some(Tok::Punct(c)) => skip.len() == 1 && skip.starts_with(*c),
                Some(Tok::Ident(w)) => w == skip,
                _ => false,
            };
            if here {
                k += 1;
            }
        }
        if is_ident(t.get(k), "Store") {
            names.insert(x.clone());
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

/// The store calls in `t`, of the store's `methods`: their token index, method and whether it
/// writes.
fn store_calls(
    t: &[Tok],
    names: &BTreeSet<String>,
    methods: &BTreeMap<String, bool>,
) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        let Some(Tok::Ident(x)) = t.get(i) else {
            continue;
        };
        if names.contains(x)
            && is_punct(t.get(i + 1), '.')
            && let Some(Tok::Ident(m)) = t.get(i + 2)
            && (is_punct(t.get(i + 3), '(') || is_punct(t.get(i + 3), ':'))
            && let Some(&writes) = methods.get(m)
            && !is_punct(t.get(i.wrapping_sub(1)), ':')
        {
            out.push((i, m.clone(), writes));
        }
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
            out.push((i, f.clone(), false));
        }
    }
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

/// One function, as the scan sees it.
#[derive(Default)]
struct Seen {
    methods: BTreeSet<String>,
    families: BTreeSet<String>,
    writes: bool,
    maker: bool,
    callees: Vec<(usize, usize)>,
}

/// A site: a function that calls the store or names a key (not a key-making function alone).
#[derive(Default)]
struct Site {
    methods: BTreeSet<String>,
    families: BTreeSet<String>,
    writes: bool,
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
        let mut todo: Vec<PathBuf> = ["src/lib.rs", "src/main.rs"]
            .iter()
            .map(|r| dir.join(r))
            .filter(|p| p.exists())
            .collect();
        while let Some(p) = todo.pop() {
            let src = std::fs::read_to_string(&p).unwrap();
            let (toks, mods) = strip_tests(&lex(&src));
            let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
            let here = p.parent().unwrap();
            let base = if ["lib", "main", "mod"].contains(&stem.as_str()) {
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
                todo.push(found);
            }
            let module = match stem.as_str() {
                "lib" | "main" => "crate".to_string(),
                "mod" => here.file_name().unwrap().to_string_lossy().into_owned(),
                _ => stem,
            };
            let path = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let funcs = functions(&toks);
            let imports = imports(&toks);
            out.push(File {
                path,
                krate: krate.clone(),
                module,
                toks,
                funcs,
                imports,
            });
        }
    }
    out
}

/// The functions a call of `path` from file `from` may be: by its module path and the file's
/// `use` items. A call through a method or a type (`x.f()`, `T::f()`) is not followed.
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
    out
}

fn scan() -> Scan {
    let files = read_files(&root());
    let methods =
        store_methods(&std::fs::read_to_string(root().join("crates/store/src/lib.rs")).unwrap());
    // Constants that name a key.
    let mut consts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in &files {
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
    // Each function: its store calls, the keys it names, what it calls.
    let mut seen: Vec<Vec<Seen>> = Vec::new();
    for (fi, f) in files.iter().enumerate() {
        let names = store_names(&f.toks);
        let found = store_calls(&f.toks, &names, &methods);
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
                    .flat_map(|p| resolve(&files, fi, p))
                    .collect();
                // A method of a constant that names a key (`NETWORKS.create(..)`): the functions
                // of that name in the crate.
                for m in const_methods(body, &consts) {
                    for (gi, h) in files.iter().enumerate().filter(|(_, h)| h.krate == f.krate) {
                        for (k, func) in h.funcs.iter().enumerate() {
                            if func.name == m {
                                callees.push((gi, k));
                            }
                        }
                    }
                }
                Seen {
                    families,
                    maker: g.maker,
                    callees,
                    ..Seen::default()
                }
            })
            .collect();
        for (at, method, writes) in found {
            // The innermost function around the call.
            let inner = f
                .funcs
                .iter()
                .enumerate()
                .filter(|(_, g)| g.body.0 < at && at < g.body.1)
                .min_by_key(|(_, g)| g.body.1 - g.body.0);
            if let Some((k, _)) = inner {
                per[k].writes |= writes;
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
            }
        }
    }
    Scan {
        sites,
        files: files.len(),
    }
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
/// A new one, in a new file or a file split by function, fails until it is given one; an entry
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

/// The families a side reads (every key its functions name) and writes (those of its functions
/// that write).
fn families(side: Side) -> (Vec<String>, Vec<String>) {
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    for ((f, g), s) in &SCAN.sites {
        if sides_of(f, g).is_some_and(|sides| sides.contains(&side)) {
            reads.extend(s.families.iter().cloned());
            if s.writes {
                writes.extend(s.families.iter().cloned());
            }
        }
    }
    (reads.into_iter().collect(), writes.into_iter().collect())
}

/// S2-1: the key prefixes the serving and the scheduling programs read and write today, as the
/// scan finds them (docs/ARCHITECTURE.md, "The controller's three programs", for each list and
/// how it differs from the lists the seam will enforce). A change of what a side touches fails
/// here, so that it is seen in review and the seam's lists follow.
#[test]
fn the_key_prefixes_of_each_side_are_pinned() {
    let (serving_reads, serving_writes) = families(Serving);
    let (scheduling_reads, scheduling_writes) = families(Scheduling);
    let found = [
        ("SERVING_READS", serving_reads, SERVING_READS),
        ("SERVING_WRITES", serving_writes, SERVING_WRITES),
        ("SCHEDULING_READS", scheduling_reads, SCHEDULING_READS),
        ("SCHEDULING_WRITES", scheduling_writes, SCHEDULING_WRITES),
    ];
    let differ: String = found
        .iter()
        .filter(|(_, now, pinned)| now != pinned)
        .map(|(n, now, _)| format!("\n{n}: {now:?}"))
        .collect();
    assert!(differ.is_empty(), "the lists the scan finds now:{differ}");
}

/// The scan's parts on small sources: what is a store call, a key, a test item, a call.
#[test]
fn the_scan_sees_what_it_must() {
    // The store's methods, from its source: a write takes a precondition or a transaction; a
    // test helper and a function's body are not methods.
    let methods = store_methods(
        "pub struct Store; impl Store {
            pub async fn get(&self, key: &Key) -> R { let x = 1; }
            pub async fn put(&self, key: Key, v: Vec<u8>, p: Precondition) -> R { fn inner() {} }
            pub async fn apply(&self, txn: Transaction) -> R { x }
            #[cfg(feature = \"test-util\")]
            pub fn stall(&self) {}
            fn private(&self) {}
        }",
    );
    let expected: BTreeMap<String, bool> = [
        ("apply".into(), true),
        ("get".into(), false),
        ("put".into(), true),
    ]
    .into();
    assert_eq!(methods, expected);
    let real =
        store_methods(&std::fs::read_to_string(root().join("crates/store/src/lib.rs")).unwrap());
    assert_eq!(
        real.values().filter(|w| **w).count(),
        3,
        "the store's writes: {real:?}"
    );
    assert_eq!(
        (real["get"], real["put"], real["delete"]),
        (false, true, true)
    );
    let methods: BTreeMap<String, bool> = [
        ("get".into(), false),
        ("put".into(), true),
        ("delete".into(), true),
        ("list".into(), false),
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
        .map(|(_, m, w)| (m, w))
        .collect();
    assert_eq!(
        found,
        [
            ("get".into(), false),
            ("delete".into(), true),
            ("list".to_string(), false)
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
}
