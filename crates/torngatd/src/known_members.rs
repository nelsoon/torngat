//! The members of the store as a program beside the controller program knows them: the serving
//! program for the joins it passes on, the operators' program for its address and its certificate.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use torngat_seam::Seam;
use torngat_seam::client::Client;
use torngat_store::NodeId;

use crate::Res;

/// How long a program's start waits for the first read of the member records.
pub(crate) const FIRST_READ: Duration = Duration::from_secs(5);
/// The wait before the member records are read again after a read that failed.
const READ_AGAIN: Duration = Duration::from_secs(1);

/// The members of the store as their records say, read behind the leader through the client and
/// kept by a watch ([`Members::follow`]). Nothing is known until the first read, nor after one
/// that failed until the next.
#[derive(Clone, Default)]
pub(crate) struct Members(Arc<RwLock<Option<torngat_members::Members>>>);

impl Members {
    pub(crate) fn set(&self, members: Option<torngat_members::Members>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = members;
    }

    /// What `f` gives of the records, or `unknown` while they are not known.
    fn of<T>(&self, unknown: T, f: impl FnOnce(&torngat_members::Members) -> T) -> T {
        let members = self.0.read().unwrap_or_else(PoisonError::into_inner);
        members.as_ref().map_or(unknown, f)
    }

    /// Reads them, within `within`.
    pub(crate) async fn read(&self, client: &Client, within: Duration) -> Res<()> {
        let deadline = tokio::time::Instant::now() + within;
        let read = async {
            let prefix = torngat_members::records_prefix()?;
            let seam = Seam::connected(client.clone());
            let read = seam.read_behind_leader(client, vec![prefix], deadline);
            let (rows, _) = tokio::time::timeout_at(deadline, read).await??;
            Res::Ok(torngat_members::Members::from_rows(rows))
        };
        let read = read.await;
        self.set(read.as_ref().ok().cloned());
        read.map(|_| ())
    }

    /// Keeps them read, for ever: at each change of a record, and again after a failure. A watch
    /// is opened before each read, so that no change between the two is missed.
    pub(crate) async fn follow(self, client: Client) {
        let seam = Seam::connected(client.clone());
        loop {
            let followed = async {
                let mut watch = seam
                    .watch_any(vec![torngat_members::records_prefix()?])
                    .await?;
                loop {
                    self.read(&client, torngat_store::READ_TIMEOUT).await?;
                    watch.next_group().await?;
                }
                #[allow(unreachable_code)]
                Res::Ok(())
            };
            if let Err(e) = followed.await {
                tracing::debug!(error = %e, "the member records are read again");
            }
            tokio::time::sleep(READ_AGAIN).await;
        }
    }

    /// The peer address of `client`'s member, if its record has one.
    pub(crate) fn own_address(&self, client: &Client) -> Option<SocketAddr> {
        let id = torngat_store::Leadership::id(client);
        self.of(None, |m| {
            let (_, r) = m.records().find(|(i, r)| *i == id && r.is_current())?;
            r.address
        })
    }

    /// Whether `ip` is a current member's peer address. While they are not known, every address
    /// is taken for one: a join is then served here and passed on to nobody, so that a failure
    /// cannot send one round.
    pub(crate) fn is_member(&self, ip: IpAddr) -> bool {
        self.of(true, |m| {
            m.records()
                .filter(|(_, r)| r.is_current())
                .filter_map(|(_, r)| r.address)
                .any(|a| a.ip().to_canonical() == ip)
        })
    }

    /// Whether member `id`'s record learns (`learner` or `ready`): the leader issues an API
    /// certificate only then (Q69 b). No while they are not known.
    pub(crate) fn learns(&self, id: NodeId) -> bool {
        use torngat_api::node::MemberState::{Learner, Ready};
        self.of(false, |m| {
            m.records()
                .any(|(i, r)| i == id && matches!(r.state, Learner | Ready))
        })
    }
}
