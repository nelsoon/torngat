//! A member's store on the peer transport, as `torngatd` runs it: the store's Raft network is
//! this transport's dialer, whose member list is the store's own records as this replica applied
//! them ([`StoredRoster`]), and the listener authorizes from the same list.
//!
//! The roster is made before the store (the store's network needs it) and follows the store once
//! it is open; until then, and whenever it cannot read the records, it answers nothing, which
//! refuses every call and dials no one.

use std::path::Path;
use std::sync::Arc;

use openraft::async_runtime::WatchReceiver;
use torngat_pki::PeerCert;
use torngat_store::{ClusterUid, NodeId, Store, StoreError};

use crate::auth::{Authority, Bootstrap};
use crate::dial::Dialer;
use crate::leader::{Judged, NameTaken, Named, Said, Taken};
use crate::listen::PeerListener;
use crate::members::{Member, Roster};
use crate::network::PeerNetwork;
use crate::{Protocol, StoredRoster};

/// A member's store, its member list and its dialer.
#[derive(Debug)]
pub struct Wired {
    pub store: Store,
    pub roster: Arc<StoredRoster>,
    pub dialer: Arc<Dialer>,
    cluster: ClusterUid,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    /// The replica's bootstrap latch, for every listener made for it.
    latch: Arc<crate::auth::BootstrapEnded>,
    /// The leader introduced to this replica (#141), for every listener made for it.
    introductions: Arc<crate::leader::Introductions>,
}

impl Wired {
    /// Opens the store in `dir` as member `id` of the cluster `cluster`, its Raft network over
    /// this transport with the peer certificate `cert` (of the cluster CA `ca_der`). The caller
    /// has checked that `dir`'s cluster uid is `cluster`.
    ///
    /// It sends in the lowest protocol number it accepts ([`Protocol::start_low`]) from Raft's
    /// first request, set before the store (and so Raft) starts; the caller raises it from the
    /// cluster's decision ([`Protocol::set_active`] on the dialer's).
    pub async fn open(
        dir: &Path,
        id: NodeId,
        cluster: ClusterUid,
        ca_der: &[u8],
        cert: Arc<PeerCert>,
        config: openraft::Config,
    ) -> Result<Self, StoreError> {
        Self::open_with(dir, id, cluster, ca_der, cert, config, Protocol::current()).await
    }

    /// [`Wired::open`] with the protocol numbers `protocol` (tests: another own number).
    pub(crate) async fn open_with(
        dir: &Path,
        id: NodeId,
        cluster: ClusterUid,
        ca_der: &[u8],
        cert: Arc<PeerCert>,
        config: openraft::Config,
        protocol: Protocol,
    ) -> Result<Self, StoreError> {
        protocol.start_low();
        let roster = Arc::new(StoredRoster::default());
        let dialer = Arc::new(
            Dialer::new(id, cluster, ca_der, cert.clone(), roster.clone()).with_protocol(protocol),
        );
        let store = Store::open(dir, id, config, PeerNetwork::new(dialer.clone())).await?;
        roster.follow(store.clone());
        Ok(Self {
            store,
            roster,
            dialer,
            cluster,
            ca_der: ca_der.to_vec(),
            cert,
            latch: Arc::default(),
            introductions: Arc::default(),
        })
    }

    /// This member's listener. `bootstrap`: the leader its instruction named, from which it takes
    /// its first data until this replica has applied its own addition ([`applied_own_addition`];
    /// then never again, for every listener made for this replica: they share one latch).
    pub fn listener(&self, bootstrap: Option<Bootstrap>) -> PeerListener {
        PeerListener::new(
            Arc::new(self.authority(bootstrap)),
            &self.ca_der,
            self.cert.clone(),
        )
    }

    /// The listener of a voter (`torngatd`'s controller run, its one caller): as
    /// [`Wired::listener`] with no bootstrap leader, and a connection from the address of a
    /// removed record also reaches the handshake while the roster allows it
    /// ([`crate::members::Roster::with_formers`]), where the gate refuses a removed member as
    /// removed: the evidence its leave guard needs when it was removed while it was stopped
    /// (Q10-2 a′). The listener of a member that does not vote, and every other, takes no former
    /// address.
    pub fn controller_listener(&self) -> PeerListener {
        PeerListener::new(
            Arc::new(self.authority(None).with_formers()),
            &self.ca_der,
            self.cert.clone(),
        )
    }

    /// The replica's bootstrap latch (tests).
    #[cfg(test)]
    pub(crate) fn latch(&self) -> &crate::auth::BootstrapEnded {
        &self.latch
    }

    /// Ends the bootstrap rule for good on every listener of this replica, made or to be made:
    /// for its owner, once it has seen the replica's own addition applied (a later change, a
    /// removal included, cannot reopen it).
    pub fn end_bootstrap(&self) {
        self.latch.end();
        self.introductions.end_named();
    }

    /// Whether the bootstrap rule is still open on this replica, its own addition not applied
    /// (read from Raft's metrics now); once it is not, an introduction a named leader made ends
    /// (#404: the named leader's word counts no longer than its own rule).
    fn latch_open(&self) -> bool {
        let added = applied_own_addition(&self.store.raft().metrics().borrow_watched());
        if self.latch.ends(added) {
            self.introductions.end_named();
            return false;
        }
        true
    }

    /// This replica's `platform/raft` rows (its records, their pins and the id counter) as it
    /// applied them.
    fn raft_rows(&self) -> Result<torngat_store::Rows, crate::leader::Dropped> {
        let prefix = torngat_members::raft_prefix().map_err(|_| "the records' prefix")?;
        self.store
            .local_view(&[prefix])
            .map(|v| v.into_stale_rows())
            .map_err(|_| "the records cannot be read now")
    }

    /// Whether this replica, if a leader was named to it, may take a leader on that leader's word
    /// now (#404, Q381 a, Q389 b): `Ok` while its bootstrap rule has not ended, its store knows no
    /// voter (read from the state Raft loaded, never from its metrics) and it holds no
    /// `platform/raft` row (whose a row is cannot be told without a voter); else why not
    /// ([`may_join`] decides from these readings).
    pub async fn joins_without_data(&self) -> Result<(), NotJoining> {
        let ended = !self.latch_open();
        let knows = knows_voters(&self.store).await.ok();
        let rows_empty = self.raft_rows().ok().map(|r| r.is_empty());
        may_join(ended, knows, rows_empty)
    }

    /// What becomes of `said`, the answer of `named` (the leader this replica's section names) to
    /// `Cluster.Leader` (#404, Q381 a, Q389 b), checked by the caller as `named`'s own answer
    /// ([`crate::leader::ask_named`]). Nothing unless the replica joins without data
    /// ([`Wired::joins_without_data`], checked again here). `FOLLOWS` holds the leader it names
    /// as the replica's introduction (renewed when it is the one held), unless that leader is
    /// this replica (its id) or `named` itself (its id, its node or its key); `LEADS` ends an
    /// introduction `named` made (the bootstrap rule takes `named`); `NONE` takes nothing and
    /// leaves the one held to its life. Only the owner of the replica's bootstrap section calls it
    /// (its ask loop, [`crate::leader::follow_named`]), with the leader that section names.
    pub async fn take_named(&self, named: &Member, said: Said) -> NameTaken {
        if let Err(not) = self.joins_without_data().await {
            return NameTaken::Nothing(not.why());
        }
        match said {
            Said::None => NameTaken::Nothing("the named leader names no leader"),
            Said::Leads => {
                self.introductions.end_named();
                NameTaken::Ended
            }
            Said::Follows(n) if n.id == self.store.id() => {
                NameTaken::Nothing("the named leader named this member")
            }
            Said::Follows(n)
                if n.id == named.id
                    || n.at.node == named.node
                    || torngat_pki::digest_eq(&n.at.spki_sha256, &named.spki_sha256) =>
            {
                NameTaken::Nothing("the named leader named itself as one it follows")
            }
            Said::Follows(n) => {
                // A window (#404): a voter learned between the check above and
                // this hold leaves one introduction by name. It lasts at most its 60 s, is judged
                // on #141's terms meanwhile (the records end it once they take or end its leader),
                // and the latch ends it once this replica's own addition is applied. It is not
                // renewed: the next answer is checked again.
                let leader = n.member();
                let new = self
                    .introductions
                    .hold_named(leader.clone(), std::time::Instant::now());
                NameTaken::Introduced { leader, new }
            }
        }
    }

    /// Whether the bootstrap rule has ended for good on this replica's listeners (read only: it
    /// ends nothing). For the program's tests.
    #[doc(hidden)]
    pub fn bootstrap_ended(&self) -> bool {
        self.latch.ends(false)
    }

    /// The authorization of this member's listener ([`Wired::listener`]).
    pub(crate) fn authority(&self, bootstrap: Option<Bootstrap>) -> Authority {
        let mut authority = Authority::new(self.store.clone(), self.cluster, self.roster.clone())
            .with_latch(self.latch.clone())
            .with_introductions(self.introductions.clone())
            .with_protocol(self.dialer.protocol().clone())
            .with_hand_overs(self.dialer.hand_overs().clone());
        if let Some(b) = bootstrap {
            authority = authority.with_bootstrap(b);
        }
        authority
    }

    /// What becomes of `leader`, the leader a round agreed on (#141, [`crate::leader`]), judged
    /// ([`crate::leader::judge`]) on this replica's records, pins and id counter as it applied
    /// them: [`Taken::Known`] once the records take it (the records decide); held as the
    /// introduction (renewed when it is the one held) while they do not and it may be; else
    /// dropped. Known or dropped, an introduction held ends (a round agreed on another leader).
    pub fn take_agreed(&self, leader: &Named) -> Taken {
        let rows = self.raft_rows();
        let votes = crate::leader::votes_here(&self.store, leader.id);
        let taken = match rows.and_then(|rows| crate::leader::judge(leader, rows, votes)) {
            Ok(Judged::Known) => Taken::Known,
            Ok(Judged::Introduce) => Taken::Introduced(
                self.introductions
                    .hold(leader.member(), std::time::Instant::now()),
            ),
            Err(why) => Taken::Dropped(why),
        };
        if !matches!(taken, Taken::Introduced(_)) {
            self.introductions.end();
        }
        taken
    }

    /// The replica's introductions (tests).
    #[cfg(test)]
    pub(crate) fn introductions(&self) -> &crate::leader::Introductions {
        &self.introductions
    }

    /// The leader introduced to this replica now ([`crate::leader::Introductions::current`]; an
    /// introduction found ended is cleared, and one a named leader made once the bootstrap rule
    /// has ended). `None` too when the records cannot be read.
    pub fn introduced(&self) -> Option<Member> {
        self.latch_open();
        let (records, left_out) = self.roster.members_with_left_out()?;
        self.introductions.current(
            &records,
            &left_out,
            |id| crate::leader::votes_here(&self.store, id),
            std::time::Instant::now(),
        )
    }

    /// The uid of the cluster this replica's store belongs to.
    pub fn cluster(&self) -> ClusterUid {
        self.cluster
    }

    /// This member's own record as this replica applied it, if it has one that is not removed.
    pub fn own(&self) -> Option<Member> {
        let id = self.store.id();
        self.roster
            .members()?
            .iter()
            .find(|m| m.id == id && !m.removed)
            .cloned()
    }
}

/// Why a joining replica takes no leader by name now ([`Wired::joins_without_data`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotJoining {
    /// For good: its own addition is applied, it knows a voter, or it holds a record. The asks
    /// of its named leader end.
    Done(crate::leader::Dropped),
    /// A reading failed: nothing is taken now, and the next period reads again.
    Unread(crate::leader::Dropped),
}

impl NotJoining {
    /// Why, for a log line.
    pub fn why(self) -> crate::leader::Dropped {
        match self {
            NotJoining::Done(why) | NotJoining::Unread(why) => why,
        }
    }
}

/// Whether a joining replica may take a leader by name, from what was read (a pure function,
/// [`Wired::joins_without_data`]): `latch_ended`, whether its bootstrap rule has ended; `knows`,
/// whether its store knows a voter; `rows_empty`, whether it holds no `platform/raft` row; `None`
/// for a reading that failed. In this order: an ended rule decides over every reading; then a
/// voter known, or a membership that cannot be read; then a row held, or rows that cannot be read.
pub(crate) fn may_join(
    latch_ended: bool,
    knows: Option<bool>,
    rows_empty: Option<bool>,
) -> Result<(), NotJoining> {
    if latch_ended {
        return Err(NotJoining::Done(
            "this replica has applied its own addition",
        ));
    }
    match knows {
        Some(false) => {}
        Some(true) => return Err(NotJoining::Done("this replica knows a voter")),
        None => {
            return Err(NotJoining::Unread(
                "this replica's membership cannot be read now",
            ));
        }
    }
    match rows_empty {
        Some(true) => Ok(()),
        Some(false) => Err(NotJoining::Done("this replica holds member records")),
        None => Err(NotJoining::Unread(
            "this replica's records cannot be read now",
        )),
    }
}

/// Whether `store`'s Raft knows a voter: a replica that does has had its first data (which does
/// not end its bootstrap leader by itself: [`applied_own_addition`]). Read from the state Raft
/// loaded from the store (its core's), not from its metrics, which show no membership until the
/// core first reports: right after the store opened they would take a replica with data for an
/// empty one.
pub async fn knows_voters(store: &Store) -> Result<bool, StoreError> {
    store
        .raft()
        .with_raft_state(|st| {
            st.membership_state
                .effective()
                .membership()
                .get_joint_config()
                .iter()
                .any(|c| !c.is_empty())
        })
        .await
        .map_err(|e| StoreError::Raft(e.to_string()))
}

/// Whether Raft's metrics `m` show that this replica has applied its own addition: its effective
/// or its committed membership names it (a voter or a learner) and its state machine has applied
/// that membership's entry (the committed one as well: a later change appended and not applied
/// yet, a removal included, does not hide an addition applied, Q132 a). What ends the bootstrap
/// rule (Q125 a): a leader's own record and pin are written before the instruction that names it,
/// and the member is added after, so a replica that has applied its addition by that leader holds
/// them (a leader that changes meanwhile: a stated limitation, see docs/SECURITY-NOTES.md).
/// Knowing a voter is not enough: Raft's first membership (the first log entry) names one, and a
/// learner's first append can stop there, before the leader's record. Never true while the core
/// has not reported (no membership yet): at a start, [`applied_own_addition_at_open`].
pub fn applied_own_addition(m: &openraft::RaftMetrics<torngat_store::TypeConfig>) -> bool {
    let applied = m.last_applied.as_ref().map(|l| l.index);
    [&m.membership_config, &m.committed_membership_config]
        .into_iter()
        .any(|c| names_applied(c, m.id, applied))
}

/// Whether the membership `c` names `id` and its entry is at or below `applied`.
fn names_applied(
    c: &openraft::alias::StoredMembershipOf<torngat_store::TypeConfig>,
    id: torngat_store::NodeId,
    applied: Option<u64>,
) -> bool {
    c.membership().get_node(&id).is_some() && c.log_id().as_ref().map(|l| l.index) <= applied
}

/// Whether Raft's metrics `m` show the entry of the effective membership applied by this
/// replica's state machine.
pub(crate) fn membership_applied(m: &openraft::RaftMetrics<torngat_store::TypeConfig>) -> bool {
    m.membership_config.log_id().as_ref().map(|l| l.index)
        <= m.last_applied.as_ref().map(|l| l.index)
}

/// [`applied_own_addition`] as `store` was loaded: the effective and committed memberships Raft
/// loaded from the store, and the index its state machine has applied, read from the store
/// itself. Not from the metrics, which show no membership until the core first reports: a start
/// after the addition would take its named leader until then.
pub async fn applied_own_addition_at_open(store: &Store) -> Result<bool, StoreError> {
    let id = store.id();
    let configs = store
        .raft()
        .with_raft_state(|st| {
            let s = &st.membership_state;
            [s.effective().clone(), s.committed().clone()]
        })
        .await
        .map_err(|e| StoreError::Raft(e.to_string()))?;
    if !configs
        .iter()
        .any(|c| c.membership().get_node(&id).is_some())
    {
        return Ok(false);
    }
    let read = StoredRoster::local_read(store.clone());
    let (_, applied) = tokio::task::spawn_blocking(move || read())
        .await
        .map_err(|e| StoreError::Raft(e.to_string()))?
        .map_err(StoreError::Raft)?;
    Ok(configs.iter().any(|c| names_applied(c, id, applied)))
}
