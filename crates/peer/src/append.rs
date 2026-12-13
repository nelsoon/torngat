//! An append from an authorized controller voter, checked while its body is decoded and before
//! Raft sees it: what the store's own leader never sends, refused.
//!
//! While decoding ([`decode`]): at most the store's [`MAX_PAYLOAD_ENTRIES`] entries (what a leader
//! of this release sends at most: one entry past it ends the decoding), and a membership entry
//! within [`crate::wire`]'s bounds (at most two configurations of at most
//! [`MAX_MEMBERSHIP_NODES`] ids, at most as many nodes, every voter a node).
//!
//! Then ([`check`]), against this replica's commit read just before:
//! - the vote is a leader's (committed);
//! - entries at consecutive indexes from the one after `prev_log_id`, their log ids increasing,
//!   none of a later leader than the vote that sends them;
//! - a `Put` value of at most the store's [`MAX_VALUE_LEN`] (the store's own writes never exceed
//!   it; its `apply` does not check entries already committed, which it must apply as they are);
//! - a transaction that keeps the rules of its version (`Transaction::check`): a version this
//!   release knows (one it does not would stop this replica when applied), within its limits,
//!   with an operation and no key twice in a list (one that breaks them would be applied as
//!   nothing). A transaction's lists are also bounded while decoding, by the store's own type;
//! - a membership entry with a voter in each configuration;
//! - no log id that contradicts this replica's commit: of a later leader at or below its index
//!   (openraft 0.10.1 takes any index below its commit as present without comparing its log id,
//!   a `debug_assert` only), or of an earlier leader above its index (openraft would append it
//!   after the commit, a `debug_assert` only, putting its log out of order);
//! - a `leader_commit` not of a later leader than the vote, and not of an earlier leader than the
//!   request's last log id at a higher index (openraft commits the lower of the two by log id,
//!   which would then be an index past the end of its log).
//!
//! In a release build openraft would accept each of these; in a debug build some stop its core.

use openraft::EntryPayload;
use openraft::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::raft::AppendEntriesRequest;
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};
use tonic::Status;
use torngat_store::types::LIST_OVER_LIMIT;
use torngat_store::{
    Command, MAX_CONDITIONS, MAX_OPERATIONS, MAX_PAYLOAD_ENTRIES, MAX_VALUE_LEN, TypeConfig,
};

use crate::Form;
use crate::wire::{EntryWire, membership_refusal};
pub use crate::wire::{MAX_MEMBERSHIP_CONFIGS, MAX_MEMBERSHIP_NODES};

/// Marks the decoding error of an append with too many entries.
const TOO_MANY: &str = "too many entries";

/// `AppendEntriesRequest` as the sender encodes it (named fields), its entries counted and their
/// memberships bounded.
#[derive(Deserialize)]
struct Wire {
    vote: VoteOf<TypeConfig>,
    prev_log_id: Option<LogIdOf<TypeConfig>>,
    #[serde(deserialize_with = "at_most_entries")]
    entries: Vec<EntryOf<TypeConfig>>,
    leader_commit: Option<LogIdOf<TypeConfig>>,
}

fn at_most_entries<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<EntryOf<TypeConfig>>, D::Error> {
    struct Bounded;
    impl<'de> Visitor<'de> for Bounded {
        type Value = Vec<EntryOf<TypeConfig>>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_PAYLOAD_ENTRIES} log entries")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let max = usize::try_from(MAX_PAYLOAD_ENTRIES).unwrap_or(usize::MAX);
            // MessagePack states the array's length first: refused before any entry is read.
            if seq.size_hint().is_some_and(|n| n > max) {
                return Err(A::Error::custom(TOO_MANY));
            }
            let mut out = Vec::new();
            while let Some(e) = seq.next_element::<EntryWire>()? {
                if out.len() == max {
                    return Err(A::Error::custom(TOO_MANY));
                }
                out.push(e.build()?);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded)
}

/// The append in `body` (of the wire form `form`), within the bounds checked while decoding.
pub(crate) fn decode(form: Form, body: &[u8]) -> Result<AppendEntriesRequest<TypeConfig>, Status> {
    let decoded = match form {
        Form::MsgpackOpenraft0_10 => rmp_serde::from_slice::<Wire>(body),
    };
    let w = decoded.map_err(|e| {
        if e.to_string().contains(LIST_OVER_LIMIT) {
            Status::invalid_argument(format!(
                "a transaction of more than {MAX_CONDITIONS} conditions or {MAX_OPERATIONS} \
                 operations"
            ))
        } else if e.to_string().contains(TOO_MANY) {
            Status::invalid_argument(format!(
                "an append of more than {MAX_PAYLOAD_ENTRIES} entries"
            ))
        } else if let Some(why) = membership_refusal(&e) {
            Status::invalid_argument(why)
        } else {
            Status::invalid_argument("malformed body")
        }
    })?;
    Ok(AppendEntriesRequest {
        vote: w.vote,
        prev_log_id: w.prev_log_id,
        entries: w.entries,
        leader_commit: w.leader_commit,
    })
}

fn refused(why: &str) -> Status {
    Status::invalid_argument(why.to_owned())
}

/// A membership with no configuration, or a configuration with no voter: after it, a replica
/// would know no voter (and refuse every real one, or take a bootstrap leader again).
pub(crate) fn has_no_voter(configs: &[std::collections::BTreeSet<u64>]) -> bool {
    configs.is_empty() || configs.iter().any(|c| c.is_empty())
}

/// Whether `id` contradicts the commit `c`: of a later leader at or below its index, or of an
/// earlier leader above it.
fn contradicts(id: &LogIdOf<TypeConfig>, c: &LogIdOf<TypeConfig>) -> bool {
    (id.index <= c.index && id > c) || (id.index > c.index && id < c)
}

/// The checks of the module's documentation; `committed` is this replica's commit, read just
/// before.
pub(crate) fn check(
    rpc: &AppendEntriesRequest<TypeConfig>,
    committed: Option<&LogIdOf<TypeConfig>>,
) -> Result<(), Status> {
    if !rpc.vote.committed {
        return Err(refused("an append whose vote is not a leader's"));
    }
    if rpc.entries.len() as u64 > MAX_PAYLOAD_ENTRIES {
        return Err(Status::invalid_argument(format!(
            "an append of more than {MAX_PAYLOAD_ENTRIES} entries"
        )));
    }
    let mut last = rpc.prev_log_id.as_ref();
    let first = rpc.prev_log_id.as_ref().map_or(0, |p| p.index + 1);
    for (next, e) in (first..).zip(&rpc.entries) {
        if e.log_id.index != next {
            return Err(refused("entries not at consecutive indexes"));
        }
        if last.is_some_and(|l| &e.log_id <= l) {
            return Err(refused("log ids not increasing"));
        }
        if e.log_id.committed_leader_id() > &rpc.vote.leader_id {
            return Err(refused(
                "an entry past the vote of the leader that sends it",
            ));
        }
        match &e.payload {
            EntryPayload::Normal(Command::Put { value, .. }) if value.len() > MAX_VALUE_LEN => {
                return Err(Status::invalid_argument(format!(
                    "a value of more than {MAX_VALUE_LEN} bytes"
                )));
            }
            EntryPayload::Normal(Command::Transaction(t)) => {
                if let Err(e) = t.check() {
                    return Err(Status::invalid_argument(format!(
                        "a transaction entry: {e}"
                    )));
                }
            }
            EntryPayload::Membership(m) if has_no_voter(m.get_joint_config()) => {
                return Err(refused("a membership with a configuration of no voter"));
            }
            EntryPayload::Membership(m)
                if m.nodes().count() > MAX_MEMBERSHIP_NODES
                    || m.get_joint_config().len() > MAX_MEMBERSHIP_CONFIGS =>
            {
                return Err(Status::invalid_argument(format!(
                    "a membership of more than {MAX_MEMBERSHIP_NODES} nodes or \
                     {MAX_MEMBERSHIP_CONFIGS} configurations"
                )));
            }
            _ => {}
        }
        last = Some(&e.log_id);
    }
    if let Some(c) = committed {
        let ids = rpc
            .prev_log_id
            .iter()
            .chain(rpc.entries.iter().map(|e| &e.log_id));
        for id in ids {
            if contradicts(id, c) {
                return Err(refused(
                    "an entry that contradicts what this replica committed",
                ));
            }
        }
    }
    if let Some(lc) = &rpc.leader_commit {
        if lc.committed_leader_id() > &rpc.vote.leader_id {
            return Err(refused(
                "a commit past the vote of the leader that sends it",
            ));
        }
        if let Some(l) = last
            && lc < l
            && lc.index > l.index
        {
            return Err(refused(
                "a commit that contradicts the entries it comes with",
            ));
        }
    }
    Ok(())
}
