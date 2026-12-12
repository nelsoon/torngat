//! What the transport knows of each member: its Raft id, its node name, the address of its peer
//! listener, the peer key pinned for it, and whether it is gone for good.
//!
//! The transport reads it through a [`Roster`], from this replica's own state: a call between
//! members cannot wait for Raft, and runs on followers. So it can be behind the cluster, in one
//! direction: a member removed since still looks like one until this replica applies the
//! removal (the leader that wrote it refuses at once). A roster that cannot tell answers
//! `None`, which refuses everything.
//!
//! A running member reads the member records (`torngat_members`) as this replica applied them
//! ([`crate::StoredRoster`]); a [`StaticRoster`] holds what its owner gives it (the tests).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};

use torngat_api::Name;
use torngat_store::NodeId;

/// What a member may do (the role is never in its certificate: its record says it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// May vote and lead.
    Controller,
    /// A copy: never leads.
    Standby,
}

/// A member as this replica knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: NodeId,
    pub node: Name,
    /// Its peer listener; its connections come from this IP address (a dialer binds to its own).
    pub address: SocketAddr,
    /// SHA-256 (lowercase hex) of the public key pinned for it: its own peer key
    /// (`platform/raft/peerkeys/<id>`), never its node's identity key. Empty when none is pinned,
    /// which no key matches.
    pub spki_sha256: String,
    pub kind: Kind,
    /// Gone for good: the record stays (ids are never reused), and every call is refused.
    pub removed: bool,
    /// Its record is `learner` or `ready`: a member that receives the store and does not vote
    /// (#144 8c, Q69 b: a member asks the leader for its API certificate only once its own record
    /// says so, as the leader issues one only then).
    pub learns: bool,
    /// Its record is `adding`, `learner` or `ready`: a member on its way in (what the bootstrap
    /// rule takes a named leader by while it is not a voter here yet, Q132 a; one `removing` is
    /// on its way out).
    pub joins: bool,
}

/// This replica's records of the members, removed ones included.
pub trait Roster: Send + Sync + std::fmt::Debug + 'static {
    /// Every record, as of now; `None` when this replica cannot tell (its store has stopped),
    /// which refuses every call and every connection.
    fn members(&self) -> Option<Arc<Vec<Member>>>;

    /// Reads the records again from this replica's own state, on a miss (a caller with no record
    /// once this replica knows voters), so that records this replica has applied but its copy
    /// does not show yet are seen. Bounded by the roster (`StoredRoster`: at most one read per
    /// `MIN_REFRESH`, misses at once sharing it). By default nothing (records held in memory are
    /// always current).
    fn refresh(&self) -> futures::future::BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// [`Roster::refresh`] started in the background, never waited for (the accept loop's miss).
    /// By default nothing.
    fn refresh_soon(self: Arc<Self>) {}

    /// The records, as [`Roster::members`] gives them, when the address of a removed record may
    /// reach a voter's handshake (Q10-2 a′: a member removed while it was stopped is then refused
    /// as removed, its leave guard's evidence); `None` when it may not, or this replica cannot
    /// tell. One copy for both answers, so the records and the permission are of one view. By
    /// default `None`.
    fn with_formers(&self) -> Option<Arc<Vec<Member>>> {
        None
    }

    /// [`Roster::members`] and what the roster left out of them, of one view (`None` as for
    /// [`Roster::members`]). By default nothing is left out.
    fn members_with_left_out(&self) -> Option<(Arc<Vec<Member>>, Arc<LeftOut>)> {
        self.members().map(|m| (m, Arc::default()))
    }
}

/// The records a roster leaves out of its members (none of them is ever taken): a record without
/// an address, removed or not, and a record that cannot be read. What the bootstrap rule needs to
/// tell a node of which this replica holds no record at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// The nodes of the records left out that could be read.
    pub nodes: Vec<Name>,
    /// A record could not be read: whose it is cannot be told.
    pub unreadable: bool,
}

impl LeftOut {
    /// Whether a record left out may be `node`'s (any, when one could not be read).
    pub fn may_name(&self, node: &Name) -> bool {
        self.unreadable || self.nodes.contains(node)
    }
}

/// Lookups in a set of records.
pub(crate) trait Records {
    /// The record of `node` that is not removed, else a removed one, else none; none also when
    /// two of its records are not removed (fail closed).
    fn by_name(&self, node: &Name) -> Option<&Member>;
    /// The record of `id` (removed or not).
    fn by_id(&self, id: NodeId) -> Option<&Member>;
    /// Whether one of the records, removed or not, is `node`'s (also where [`Records::by_name`]
    /// names none: two that are not removed).
    fn names(&self, node: &Name) -> bool;
    /// Whether `spki` is the key pinned for one of `node`'s removed records (an earlier
    /// membership of that node, which a renewal or a removal ended).
    fn removed_with_key(&self, node: &Name, spki: &str) -> bool;
    /// Whether `ip` is the address of a member that is not removed.
    fn admits(&self, ip: IpAddr) -> bool;
    /// Whether `ip` is the address of a removed record (a former member's).
    fn admits_former(&self, ip: IpAddr) -> bool;
}

impl Records for [Member] {
    fn by_name(&self, node: &Name) -> Option<&Member> {
        let mut current = self.iter().filter(|m| &m.node == node && !m.removed);
        match (current.next(), current.next()) {
            (Some(m), None) => Some(m),
            // Two records that are not removed for one node: which one holds cannot be told,
            // so neither does (the node is refused as one without a record).
            (Some(_), Some(_)) => None,
            (None, _) => self.iter().find(|m| &m.node == node),
        }
    }

    fn by_id(&self, id: NodeId) -> Option<&Member> {
        self.iter().find(|m| m.id == id)
    }

    fn names(&self, node: &Name) -> bool {
        self.iter().any(|m| &m.node == node)
    }

    fn removed_with_key(&self, node: &Name, spki: &str) -> bool {
        self.iter().any(|m| {
            m.removed
                && &m.node == node
                && !m.spki_sha256.is_empty()
                && torngat_pki::digest_eq(spki, &m.spki_sha256)
        })
    }

    fn admits(&self, ip: IpAddr) -> bool {
        self.iter()
            .any(|m| !m.removed && same_ip(m.address.ip(), ip))
    }

    fn admits_former(&self, ip: IpAddr) -> bool {
        self.iter()
            .any(|m| m.removed && same_ip(m.address.ip(), ip))
    }
}

/// Whether two addresses are one host's, an IPv4 address and its IPv6-mapped form alike (what a
/// dual-stack socket shows of an IPv4 peer).
pub(crate) fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

/// Records held in memory, replaced as a whole by their owner.
#[derive(Debug, Default)]
pub struct StaticRoster {
    members: RwLock<Arc<Vec<Member>>>,
    left_out: Arc<LeftOut>,
}

impl StaticRoster {
    pub fn new(members: Vec<Member>) -> Arc<Self> {
        Self::with_left_out(members, LeftOut::default())
    }

    /// Records, and records left out of them (as a stored roster leaves some out).
    pub fn with_left_out(members: Vec<Member>, left_out: LeftOut) -> Arc<Self> {
        Arc::new(Self {
            members: RwLock::new(Arc::new(members)),
            left_out: Arc::new(left_out),
        })
    }

    /// Changes the records: what the next call and the next connection see.
    pub fn update(&self, change: impl FnOnce(&mut Vec<Member>)) {
        let mut g = self.members.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = g.as_ref().clone();
        change(&mut next);
        *g = Arc::new(next);
    }
}

impl Roster for StaticRoster {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        Some(
            self.members
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    /// Records held in memory hold no recovery: former addresses may be taken.
    fn with_formers(&self) -> Option<Arc<Vec<Member>>> {
        self.members()
    }

    fn members_with_left_out(&self) -> Option<(Arc<Vec<Member>>, Arc<LeftOut>)> {
        Some((self.members()?, self.left_out.clone()))
    }
}
