//! A provider network's address allocations (#144 S2-4n, owner's decision Q460 b): a record of
//! their own, `network/allocations/provider/<provider network name>`, never in the provider
//! network's object. The controller's interface pass gives and frees addresses in it; the API
//! shows it as the network's `status.allocations` and deletes it with the network; the node index
//! sends each node its own NAT address from the egress network's record. Here, because both the
//! controller and the API server name it; it is no part of the public API (`api/`).
//!
//! At-rest format, version 1: JSON `{"v":1,"network_uid":"<uuid>","allocations":{"<ip>":"<uuid>"}}`,
//! the addresses in order, at most [`MAX_PREFIX_ADDRESSES`] of them, no other field. A record of
//! another version, one that does not decode or one over that bound is unreadable, never empty:
//! nothing is given or freed on its network. `network_uid` is the provider network's uid: a record
//! of another uid belongs to a network deleted since, and gives the network of its name nothing.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_api::network::MAX_PREFIX_ADDRESSES;
use torngat_store::{Condition, Key, KeyError, Prefix, Versioned};
use uuid::Uuid;

/// The format's version.
pub const VERSION: u32 = 1;

/// The allocations of one provider network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocations {
    /// [`VERSION`].
    pub v: u32,
    /// The provider network's uid.
    pub network_uid: Uuid,
    /// Address to its owner: an instance's uid, or a node's for its NAT address on the egress
    /// network.
    pub allocations: BTreeMap<Ipv4Addr, Uuid>,
}

/// A record of another version, one that does not decode, or one over the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an address allocation record of another version, or that does not decode")]
pub struct Unreadable;

impl Allocations {
    /// No address given, on the network `network_uid`.
    pub fn empty(network_uid: Uuid) -> Self {
        Self {
            v: VERSION,
            network_uid,
            allocations: BTreeMap::new(),
        }
    }

    /// A stored record, if it is of this version and shape.
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        let r: Self = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
        if r.v != VERSION || r.allocations.len() > MAX_PREFIX_ADDRESSES as usize {
            return Err(Unreadable);
        }
        Ok(r)
    }

    /// As stored.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// This record if it is of the provider network `uid`. One of another uid is of a network
    /// deleted since: it gives the network of its name nothing.
    pub fn of_network(&self, uid: Uuid) -> Option<&Self> {
        (self.network_uid == uid).then_some(self)
    }

    /// The address `owner` holds here.
    pub fn of(&self, owner: Uuid) -> Option<Ipv4Addr> {
        self.allocations
            .iter()
            .find(|(_, u)| **u == owner)
            .map(|(ip, _)| *ip)
    }
}

/// The record of the provider network `network`.
pub fn key(network: &Name) -> Result<Key, KeyError> {
    Key::new("network", ["allocations", "provider", network.as_str()])
}

/// Every provider network's record.
pub fn prefix() -> Result<Prefix, KeyError> {
    Prefix::new("network", ["allocations", "provider"])
}

/// The condition that the record at `key` is still as `read` (`None`: still absent).
pub fn as_read(key: &Key, read: Option<&Versioned>) -> Condition {
    match read {
        Some(v) => Condition::Revision {
            key: key.clone(),
            revision: v.revision,
        },
        None => Condition::Absent { key: key.clone() },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Version 1, byte for byte. Added, never edited: a record stored by this release must read
    /// the same in every later one, or be refused explicitly.
    #[test]
    fn the_provider_allocations_known_answer() {
        const V1: &[u8] = br#"{"v":1,"network_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","allocations":{"203.0.113.10":"0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8","203.0.113.11":"0193b2a4-7e8f-7091-a2b3-c4d5e6f70819"}}"#;
        let record = Allocations {
            v: 1,
            network_uid: "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b".parse().unwrap(),
            allocations: BTreeMap::from([
                (
                    ip("203.0.113.10"),
                    "0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8".parse().unwrap(),
                ),
                (
                    ip("203.0.113.11"),
                    "0193b2a4-7e8f-7091-a2b3-c4d5e6f70819".parse().unwrap(),
                ),
            ]),
        };
        assert_eq!(record.encode().unwrap(), V1);
        assert_eq!(Allocations::decode(V1), Ok(record));
        assert_eq!(
            key(&Name::new("public").unwrap()).unwrap().as_str(),
            "network/allocations/provider/public"
        );
    }

    /// A record of another version, of another shape or that does not decode is unreadable, not
    /// empty.
    #[test]
    fn a_record_of_another_version_or_shape_is_unreadable() {
        let u = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
        for bad in [
            format!(r#"{{"v":2,"network_uid":"{u}","allocations":{{}}}}"#),
            format!(r#"{{"v":0,"network_uid":"{u}","allocations":{{}}}}"#),
            format!(r#"{{"network_uid":"{u}","allocations":{{}}}}"#),
            format!(r#"{{"v":1,"network_uid":"{u}","allocations":{{}},"more":1}}"#),
            format!(r#"{{"v":1,"network_uid":"{u}","allocations":{{"x":"{u}"}}}}"#),
            r#"{"v":1,"allocations":{}}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert_eq!(
                Allocations::decode(bad.as_bytes()),
                Err(Unreadable),
                "{bad}"
            );
        }
        // More than a network can hold.
        let mut over = Allocations::empty(u.parse().unwrap());
        for i in 0..=MAX_PREFIX_ADDRESSES {
            over.allocations
                .insert(Ipv4Addr::from(0x0a00_0000 + i), Uuid::nil());
        }
        assert_eq!(
            Allocations::decode(&over.encode().unwrap()),
            Err(Unreadable)
        );
        over.allocations.pop_last();
        assert!(Allocations::decode(&over.encode().unwrap()).is_ok());
    }

    /// A record is of the provider network of its uid only: one of another uid (a network
    /// deleted since) is of none.
    #[test]
    fn a_record_is_of_its_network_s_uid_only() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let r = Allocations::empty(a);
        assert_eq!(r.of_network(a), Some(&r));
        assert_eq!(r.of_network(b), None);
    }
}
