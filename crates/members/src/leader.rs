//! Who leads, and whether this controller is current: the two answers that routing to the leader
//! needs, for nodes (the control endpoint) and for the API, kept in one place so that both decide
//! the same way.
//!
//! - [`Leader`] answers [`Leading`]: this replica, another member (its node, Raft id and
//!   addresses), or nobody known. From this replica's Raft state and the member records it has
//!   applied, without a quorum round: it decides where a caller is sent, never whether an act may
//!   be done (every act that needs the leader keeps its `Store::confirm_leader`).
//! - [`Current`] answers whether this controller was current lately ([`Lead`]). The leader's half:
//!   a quorum confirmed it as the leader less than `confirmed_for` ago (3 s); not confirmed for
//!   `grace` (10 s), or known not to lead, it has lost. The half for a member that does not lead
//!   (a read index of the leader applied lately) comes with the local reads that need it.
//!
//! Lives here, under the crates that route (`torngat_controller` for nodes, `torngat_apiserver`
//! for the API), because neither of those depends on the other.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use torngat_api::Name;
use torngat_store::{NodeId, Store, Unconfirmed};

use crate::{API_PORT, CONTROL_PORT, JOIN_PORT, api_address, control_address, join_address};

/// Who leads, as this replica sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leading {
    /// This replica takes itself for the leader (not proof: see [`Current`]).
    Me,
    /// Another member.
    Other(Known),
    /// No leader known now (an election, or a replica cut off).
    Nobody,
}

/// A member that leads, as far as this replica's records tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub id: NodeId,
    /// Its node; `None` when this replica has no current record of that id with an address (not
    /// applied yet, or a member made without a peer address).
    pub node: Option<Name>,
    /// Its control endpoint, which nodes dial; `None` as `node`.
    pub control: Option<SocketAddr>,
    /// Its API on the network; `None` as `node`.
    pub api: Option<SocketAddr>,
    /// Its join endpoint, where a controller that does not lead passes join connections on;
    /// `None` as `node`.
    pub join: Option<SocketAddr>,
}

/// The node and peer address of member `id`, from the records this replica applied: `None` for
/// an id with no current record with an address.
pub type Records = Arc<dyn Fn(NodeId) -> Option<(Name, SocketAddr)> + Send + Sync>;

/// Answers [`Leading`] for one replica.
#[derive(Clone)]
pub struct Leader {
    store: Store,
    records: Records,
    control_port: u16,
    api_port: u16,
    join_port: u16,
}

impl std::fmt::Debug for Leader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leader")
            .field("control_port", &self.control_port)
            .field("api_port", &self.api_port)
            .field("join_port", &self.join_port)
            .finish_non_exhaustive()
    }
}

impl Leader {
    /// Who leads `store`'s group, the members named from `records`, their addresses at
    /// [`CONTROL_PORT`], [`API_PORT`] and [`JOIN_PORT`].
    pub fn new(store: Store, records: Records) -> Self {
        Self {
            store,
            records,
            control_port: CONTROL_PORT,
            api_port: API_PORT,
            join_port: JOIN_PORT,
        }
    }

    /// A leader known by its id only: no records (a controller without its peer transport, as in
    /// tests that run one controller).
    pub fn unnamed(store: Store) -> Self {
        Self::new(store, Arc::new(|_| None))
    }

    /// The same, with the controllers' control endpoints at `control` and their API at `api`
    /// (tests: controllers that share one machine).
    pub fn with_ports(mut self, control: u16, api: u16) -> Self {
        self.control_port = control;
        self.api_port = api;
        self
    }

    /// The same, with the controllers' join endpoints at `join` (tests).
    pub fn with_join_port(mut self, join: u16) -> Self {
        self.join_port = join;
        self
    }

    /// The port of every controller's control endpoint.
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    /// Who leads now.
    pub fn leading(&self) -> Leading {
        match self.store.known_leader() {
            None => Leading::Nobody,
            Some(id) if id == self.store.id() => Leading::Me,
            Some(id) => {
                let found = (self.records)(id);
                Leading::Other(Known {
                    id,
                    control: found
                        .as_ref()
                        .map(|(_, a)| control_address(*a, self.control_port)),
                    api: found.as_ref().map(|(_, a)| api_address(*a, self.api_port)),
                    join: found
                        .as_ref()
                        .map(|(_, a)| join_address(*a, self.join_port)),
                    node: found.map(|(n, _)| n),
                })
            }
        }
    }
}

/// What a controller may do as the leader, from its last confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lead {
    /// Confirmed less than `confirmed_for` ago: it serves.
    Serving,
    /// Not confirmed lately, but not known to have lost: it sends nothing.
    Waiting,
    /// Known not to lead (another leader, Raft stopped), or unconfirmed past `grace`.
    Lost,
}

/// A confirmation younger than this makes the leader current.
pub const CONFIRMED_FOR: Duration = Duration::from_secs(3);

/// Without a confirmation for this long, but no definite answer either, the leader has lost.
/// Eight times the longest election timeout.
pub const CONFIRM_GRACE: Duration = Duration::from_secs(10);

/// Whether this controller is current, as the leader: shared by whoever confirms it (the node
/// index's task) and whoever asks.
#[derive(Clone)]
pub struct Current(Arc<CurrentState>);

struct CurrentState {
    store: Store,
    confirmed_for: Duration,
    grace: Duration,
    held: Mutex<Confirmation>,
}

#[derive(Debug, Default)]
struct Confirmation {
    /// When this replica was last confirmed as the leader (a quorum acknowledged it and what was
    /// committed before was applied); taken before the try started.
    at: Option<Instant>,
    /// The last confirmation said definitely that it does not lead.
    lost: bool,
}

impl std::fmt::Debug for Current {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Current")
            .field("lead", &self.lead())
            .finish_non_exhaustive()
    }
}

impl Current {
    /// Never confirmed yet, with [`CONFIRMED_FOR`] and [`CONFIRM_GRACE`].
    pub fn new(store: Store) -> Self {
        Self::with_bounds(store, CONFIRMED_FOR, CONFIRM_GRACE)
    }

    /// Never confirmed yet, with other bounds (tests).
    pub fn with_bounds(store: Store, confirmed_for: Duration, grace: Duration) -> Self {
        Self(Arc::new(CurrentState {
            store,
            confirmed_for,
            grace,
            held: Mutex::default(),
        }))
    }

    /// What this controller may do as the leader now.
    pub fn lead(&self) -> Lead {
        self.lead_of(&self.held())
    }

    /// Whether this controller has lost the lead it held, for something that began at `since` (a
    /// console session): [`Lead::Lost`] after a confirmation was recorded, or a definite answer
    /// that it does not lead, and either a confirmation started at or after `since` was recorded,
    /// or `since` is older than the grace. So what was recorded before `since` (a loss, or a
    /// confirmation grown old, as just after this controller takes the lead back) is not taken
    /// for a loss until a confirmation since then had the time to come: the lead is lost at most
    /// the grace after the later of `since` and the last confirmation. One never confirmed
    /// (nothing records its confirmations yet, as at its start or in tests) has not lost it:
    /// whoever asks also looks at [`Leader::leading`].
    pub fn lost_since(&self, since: Instant) -> bool {
        let held = self.held();
        (held.at.is_some() || held.lost)
            && self.lead_of(&held) == Lead::Lost
            && (held.at.is_some_and(|at| at >= since) || since.elapsed() >= self.0.grace)
    }

    /// Whether the last confirmation said definitely that this replica does not lead (another
    /// leader, Raft stopped): until one succeeds again, whatever its Raft state still says.
    pub fn told_not_leader(&self) -> bool {
        self.held().lost
    }

    /// Records the outcome of a confirmation started at `at`: what it was a moment before (the
    /// last confirmation grown old included) and what it is now. A confirmation keeps the latest
    /// start recorded: today one task records them, one after the other, but a second recorder (a
    /// follower's state, 7d) could finish an older one later, which must not age the leader's.
    pub fn record(&self, at: Instant, outcome: &Result<(), Unconfirmed>) -> (Lead, Lead) {
        let mut held = self.held();
        let before = self.lead_of(&held);
        match outcome {
            Ok(()) => {
                held.at = Some(held.at.map_or(at, |t| t.max(at)));
                held.lost = false;
            }
            Err(e) if e.is_definite() => held.lost = true,
            // Late: the last confirmation ages.
            Err(_) => {}
        }
        (before, self.lead_of(&held))
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Confirmation> {
        self.0.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lead_of(&self, c: &Confirmation) -> Lead {
        if c.lost || !self.0.store.believes_leader() {
            return Lead::Lost;
        }
        match c.at.map(|t| t.elapsed()) {
            Some(age) if age < self.0.confirmed_for => Lead::Serving,
            Some(age) if age < self.0.grace => Lead::Waiting,
            _ => Lead::Lost,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;
    use torngat_store::testnet::TestNet;

    async fn single(dir: &std::path::Path) -> Store {
        let net = TestNet::default();
        let store = Store::open(dir, 1, torngat_store::default_config(), net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        store
            .initialize(BTreeMap::from([(1, torngat_store::Node::default())]))
            .await
            .unwrap();
        store
            .raft()
            .wait(Some(Duration::from_secs(10)))
            .current_leader(1, "leader")
            .await
            .unwrap();
        store
    }

    /// The addresses of a controller are the IP address of its peer listener at the control,
    /// API and join ports.
    #[test]
    fn a_controller_is_reached_at_its_peer_address_on_the_ports() {
        let peer: SocketAddr = "192.0.2.7:7444".parse().unwrap();
        assert_eq!(
            control_address(peer, CONTROL_PORT),
            "192.0.2.7:7443".parse().unwrap()
        );
        assert_eq!(
            api_address(peer, API_PORT),
            "192.0.2.7:8443".parse().unwrap()
        );
        let v6: SocketAddr = "[2001:db8::7]:7444".parse().unwrap();
        assert_eq!(
            control_address(v6, CONTROL_PORT),
            "[2001:db8::7]:7443".parse().unwrap()
        );
        assert_eq!(
            join_address(v6, JOIN_PORT),
            "[2001:db8::7]:7444".parse().unwrap()
        );
        assert_eq!(
            join_address("192.0.2.7:7445".parse().unwrap(), JOIN_PORT),
            "192.0.2.7:7444".parse().unwrap()
        );
        assert_eq!((CONTROL_PORT, API_PORT, JOIN_PORT), (7443, 8443, 7444));
    }

    /// The single voter leads itself.
    #[tokio::test]
    async fn a_single_voter_leads_itself() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let leader = Leader::unnamed(store.clone());
        assert_eq!(leader.leading(), Leading::Me);
        store.shutdown().await.unwrap();
    }

    /// The leader as the current one: serving while confirmed within the bound, waiting after it,
    /// lost after the grace or on a definite answer, and serving again once confirmed.
    #[tokio::test]
    async fn the_leader_is_current_only_while_confirmed_lately() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(200),
            Duration::from_millis(400),
        );
        assert_eq!(current.lead(), Lead::Lost, "never confirmed");
        let (before, after) = current.record(Instant::now(), &Ok(()));
        assert_eq!((before, after), (Lead::Lost, Lead::Serving));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(current.lead(), Lead::Waiting);
        // A late answer changes nothing at once.
        assert_eq!(
            current.record(Instant::now(), &Err(Unconfirmed::QuorumLate)),
            (Lead::Waiting, Lead::Waiting)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(current.lead(), Lead::Lost);
        current.record(Instant::now(), &Ok(()));
        assert_eq!(current.lead(), Lead::Serving);
        let definite = Err(Unconfirmed::NotLeader { leader: Some(2) });
        assert_eq!(
            current.record(Instant::now(), &definite),
            (Lead::Serving, Lead::Lost)
        );
        assert!(current.lost_since(Instant::now().checked_sub(Duration::from_secs(60)).unwrap()));
        store.shutdown().await.unwrap();
    }

    /// Lost only after the lead was held: never confirmed is not lost (nothing records yet);
    /// confirmed, then unconfirmed past the grace, or told definitely, is. What was recorded before
    /// `since` counts only once a confirmation since then is recorded, or past the grace.
    #[tokio::test]
    async fn only_a_lead_once_held_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let grace = Duration::from_millis(300);
        let current = Current::with_bounds(store.clone(), Duration::from_millis(100), grace);
        let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        assert_eq!(current.lead(), Lead::Lost);
        assert!(!current.lost_since(long_ago), "never confirmed");
        current.record(Instant::now(), &Ok(()));
        assert!(!current.lost_since(long_ago));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(current.lead(), Lead::Waiting);
        assert!(!current.lost_since(long_ago), "within the grace");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(current.lost_since(long_ago), "past the grace");
        // Grown old before `since`: not lost until the grace from `since`, or a later loss.
        let since = Instant::now();
        assert!(!current.lost_since(since), "grown old before since");
        current.record(Instant::now(), &Ok(()));
        assert!(!current.lost_since(since), "confirmed since");
        tokio::time::sleep(grace + Duration::from_millis(50)).await;
        assert!(
            current.lost_since(since),
            "confirmed since, then past the grace"
        );
        let told = Current::new(store.clone());
        told.record(
            Instant::now(),
            &Err(Unconfirmed::NotLeader { leader: Some(2) }),
        );
        assert!(told.lost_since(long_ago), "a definite answer");
        assert!(
            !told.lost_since(Instant::now()),
            "a definite answer recorded before since"
        );
        store.shutdown().await.unwrap();
    }

    /// A confirmation recorded after a later one does not age it: the latest start is kept.
    #[tokio::test]
    async fn an_older_confirmation_recorded_late_does_not_age_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            std::time::Duration::from_secs(3),
            std::time::Duration::from_secs(10),
        );
        let now = Instant::now();
        let old = now.checked_sub(std::time::Duration::from_secs(5)).unwrap();
        current.record(now, &Ok(()));
        assert_eq!(current.lead(), Lead::Serving);
        current.record(old, &Ok(()));
        assert_eq!(current.lead(), Lead::Serving, "still the newer start");
        store.shutdown().await.unwrap();
    }
}
