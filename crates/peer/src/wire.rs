//! Bounded decoding of what a peer sends that holds a membership: an append's entries and a
//! snapshot's head. openraft's own types decode a membership with no bound on its configurations,
//! their ids or its nodes, and an element decoded takes far more memory than its encoded byte (an
//! empty set is one byte, 24 in memory), so these mirror types refuse what is past the bounds
//! while decoding: at most [`MAX_MEMBERSHIP_CONFIGS`] configurations of at most
//! [`MAX_MEMBERSHIP_NODES`] ids each, and at most [`MAX_MEMBERSHIP_NODES`] nodes. They decode the
//! same encoded form as openraft's (field and variant names), then build openraft's types with
//! their public constructors.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use openraft::alias::{EntryOf, LogIdOf, MembershipOf, SnapshotMetaOf, VoteOf};
use openraft::{EntryPayload, StoredMembership};
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use torngat_store::{Command, Node, NodeId, TypeConfig};

/// Most nodes (voters and learners) in a membership, and most ids in one of its configurations:
/// R2 has three controllers and a few standbys. Proposed, to confirm.
pub const MAX_MEMBERSHIP_NODES: usize = 64;
/// A membership is uniform (one configuration) or joint (two).
pub const MAX_MEMBERSHIP_CONFIGS: usize = 2;

/// Marks a decoding error of a membership past its bounds.
pub(crate) const MEMBERSHIP_TOO_LARGE: &str = "a membership past its bounds";
/// Marks a decoding error of a membership whose voters have no node.
const VOTER_WITHOUT_NODE: &str = "a membership whose voters have no node";

/// A sequence of at most `MAX` elements, refused while decoding past that (MessagePack states its
/// length first: refused before any element is read).
pub(crate) struct AtMost<T, const MAX: usize>(pub Vec<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for AtMost<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const MAX: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for V<T, MAX> {
            type Value = AtMost<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX} elements")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.size_hint().is_some_and(|n| n > MAX) {
                    return Err(A::Error::custom(MEMBERSHIP_TOO_LARGE));
                }
                let mut out = Vec::new();
                while let Some(e) = seq.next_element()? {
                    if out.len() == MAX {
                        return Err(A::Error::custom(MEMBERSHIP_TOO_LARGE));
                    }
                    out.push(e);
                }
                Ok(AtMost(out))
            }
        }
        d.deserialize_seq(V::<T, MAX>(PhantomData))
    }
}

/// A map of at most [`MAX_MEMBERSHIP_NODES`] nodes, refused while decoding past that.
struct Nodes(BTreeMap<NodeId, Node>);

impl<'de> Deserialize<'de> for Nodes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Nodes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX_MEMBERSHIP_NODES} nodes")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                if map.size_hint().is_some_and(|n| n > MAX_MEMBERSHIP_NODES) {
                    return Err(A::Error::custom(MEMBERSHIP_TOO_LARGE));
                }
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry()? {
                    if out.len() == MAX_MEMBERSHIP_NODES {
                        return Err(A::Error::custom(MEMBERSHIP_TOO_LARGE));
                    }
                    out.insert(k, v);
                }
                Ok(Nodes(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// openraft's `Membership`, bounded.
#[derive(Deserialize)]
struct MembershipWire {
    configs: AtMost<AtMost<NodeId, MAX_MEMBERSHIP_NODES>, MAX_MEMBERSHIP_CONFIGS>,
    nodes: Nodes,
}

impl MembershipWire {
    fn build<E: serde::de::Error>(self) -> Result<MembershipOf<TypeConfig>, E> {
        let configs: Vec<BTreeSet<NodeId>> = self
            .configs
            .0
            .into_iter()
            .map(|c| c.0.into_iter().collect())
            .collect();
        MembershipOf::<TypeConfig>::new(configs, self.nodes.0)
            .map_err(|_| E::custom(VOTER_WITHOUT_NODE))
    }
}

/// openraft's `EntryPayload`, its membership bounded.
#[derive(Deserialize)]
enum PayloadWire {
    Blank,
    Normal(Command),
    Membership(MembershipWire),
}

/// openraft's `Entry`, its membership bounded.
#[derive(Deserialize)]
pub(crate) struct EntryWire {
    log_id: LogIdOf<TypeConfig>,
    payload: PayloadWire,
}

impl EntryWire {
    pub(crate) fn build<E: serde::de::Error>(self) -> Result<EntryOf<TypeConfig>, E> {
        let payload = match self.payload {
            PayloadWire::Blank => EntryPayload::Blank,
            PayloadWire::Normal(c) => EntryPayload::Normal(c),
            PayloadWire::Membership(m) => EntryPayload::Membership(m.build()?),
        };
        Ok(EntryOf::<TypeConfig> {
            log_id: self.log_id,
            payload,
        })
    }
}

/// openraft's `StoredMembership`, bounded.
#[derive(Deserialize)]
struct StoredWire {
    log_id: Option<LogIdOf<TypeConfig>>,
    membership: MembershipWire,
}

/// openraft's `SnapshotMeta`, its membership bounded. openraft 0.10.1 writes a third field,
/// `snapshot_id`, always empty (kept for 0.9), and ignores it when reading. This mirror leaves it
/// out, which is safe with the named form the peer protocol uses (a map: serde skips a key it does
/// not know), and only with it: in the positional form (an array) the third element would be left
/// unread. The sender's form is chosen by [`crate::Form`], which names only the named form today.
#[derive(Deserialize)]
struct MetaWire {
    last_log_id: Option<LogIdOf<TypeConfig>>,
    last_membership: StoredWire,
}

/// A snapshot's head: the vote and the meta, as the sender encodes the pair.
#[derive(Deserialize)]
struct HeadWire(VoteOf<TypeConfig>, MetaWire);

/// The vote and the meta of a snapshot's head, its membership bounded while decoding.
pub(crate) fn decode_head<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<(VoteOf<TypeConfig>, SnapshotMetaOf<TypeConfig>), D::Error> {
    let HeadWire(vote, meta) = HeadWire::deserialize(d)?;
    let stored = meta.last_membership;
    let membership = stored.membership.build()?;
    Ok((
        vote,
        SnapshotMetaOf::<TypeConfig> {
            last_log_id: meta.last_log_id,
            last_membership: StoredMembership::new(stored.log_id, membership),
        },
    ))
}

/// Whether a decoding error is one of the membership's bounds, and its refusal's text.
pub(crate) fn membership_refusal(e: &impl fmt::Display) -> Option<String> {
    let text = e.to_string();
    if text.contains(MEMBERSHIP_TOO_LARGE) {
        Some(format!(
            "a membership of more than {MAX_MEMBERSHIP_NODES} nodes or {MAX_MEMBERSHIP_CONFIGS} configurations"
        ))
    } else if text.contains(VOTER_WITHOUT_NODE) {
        Some(VOTER_WITHOUT_NODE.to_owned())
    } else {
        None
    }
}
