//! An append from an authorized controller voter, checked after its body is decoded and before
//! Raft sees it: what the store's own leader never sends, refused.
//!
//! - At most the store's [`MAX_PAYLOAD_ENTRIES`] entries (what a leader of this release sends at
//!   most), counted while the body is decoded: one entry past it ends the decoding.
//! - Entries at consecutive indexes from the one after `prev_log_id`, their log ids increasing,
//!   none of a later leader than the vote that sends them.
//! - A `Put` value of at most the store's [`MAX_VALUE_LEN`] (the store's own writes never exceed
//!   it; its `apply` does not check entries already committed, which it must apply as they are).
//! - A membership of at most [`MAX_MEMBERSHIP_NODES`] nodes, in one or two configurations
//!   (uniform or joint).
//! - No log id at or below what this replica committed that is of a later leader than its commit:
//!   openraft 0.10.1 takes any index below its commit as present without comparing its log id
//!   (a `debug_assert` only), so in a release build such an entry is ignored, and in a debug build
//!   it stops Raft's core. Refused here either way, against the commit read just before.

use openraft::EntryPayload;
use openraft::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::raft::AppendEntriesRequest;
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};
use tonic::Status;
use torngat_store::{Command, MAX_PAYLOAD_ENTRIES, MAX_VALUE_LEN, TypeConfig};

use crate::Form;

/// Most nodes (voters and learners) in a membership entry, and what one replica's membership is
/// expected to hold: R2 has three controllers and a few standbys. Proposed, to confirm.
pub const MAX_MEMBERSHIP_NODES: usize = 64;
/// A membership is uniform (one configuration) or joint (two).
const MAX_MEMBERSHIP_CONFIGS: usize = 2;

/// Marks the decoding error of an append with too many entries.
const TOO_MANY: &str = "too many entries";

/// `AppendEntriesRequest` as the sender encodes it (named fields), with its entries counted.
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
            while let Some(e) = seq.next_element()? {
                if out.len() == max {
                    return Err(A::Error::custom(TOO_MANY));
                }
                out.push(e);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded)
}

/// The append in `body` (of the wire form `form`), at most [`MAX_PAYLOAD_ENTRIES`] entries.
pub(crate) fn decode(form: Form, body: &[u8]) -> Result<AppendEntriesRequest<TypeConfig>, Status> {
    let decoded = match form {
        Form::MsgpackOpenraft0_10 => rmp_serde::from_slice::<Wire>(body),
    };
    let w = decoded.map_err(|e| {
        if e.to_string().contains(TOO_MANY) {
            Status::invalid_argument(format!(
                "an append of more than {MAX_PAYLOAD_ENTRIES} entries"
            ))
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

/// The checks of the module's documentation; `committed` is this replica's commit, read just
/// before.
pub(crate) fn check(
    rpc: &AppendEntriesRequest<TypeConfig>,
    committed: Option<&LogIdOf<TypeConfig>>,
) -> Result<(), Status> {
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
            EntryPayload::Membership(m)
                if m.nodes().count() > MAX_MEMBERSHIP_NODES
                    || m.get_joint_config().len() > MAX_MEMBERSHIP_CONFIGS =>
            {
                return Err(Status::invalid_argument(format!(
                    "a membership of more than {MAX_MEMBERSHIP_NODES} nodes or two configurations"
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
            if id.index <= c.index && id > c {
                return Err(refused(
                    "an entry that rewrites what this replica committed",
                ));
            }
        }
    }
    Ok(())
}
