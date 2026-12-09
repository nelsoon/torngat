//! The keys a leader needs (the cluster CA's key and the platform key), given to a controller
//! member that does not vote yet on its own peer connection (#144, S1-4, `Cluster.TakeControllerKeys`),
//! so that nothing between the member and the leader (the node's agent, its control connection)
//! takes part in it or sees them.
//!
//! - The listener takes the call only from a member whose record is a controller's and that is a
//!   learner (never a voter) in this replica's membership, that the gate admitted: a valid peer certificate for the key pinned for
//!   it, a record that is not removed. A listener given no [`Giver`] (a member that does not hold
//!   the keys) refuses it as an unknown call, as a member of an earlier release does.
//! - The [`Giver`] (given by `torngatd` on a controller that holds them) decides, with the
//!   leader's own checks (`torngat_controller::controller_keys`): the caller's id and the key it
//!   presented are what it hears, never a name or a key from the request, which carries none.
//! - The caller ([`take`]) asks the member it takes for the leader, over a connection verified for
//!   that member's name and pinned key, and checks the answer's envelope; the keys it gets are
//!   checked by its owner (against its CA certificate and the store's platform key id) before they
//!   are written. The answer zeroes what is left of them when it is dropped, and its `Debug` shows
//!   nothing.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use tonic::Request;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::{ControllerKeysReply, ControllerKeysRequest};
use torngat_store::Store;

use crate::MAX_REPLY_BYTES;
use crate::auth::Caller;
use crate::dial::{CallError, Dialer};

/// The leader's side: the keys for member `caller` (authorized by the gate: its id and the key of
/// the peer certificate it presented), in an answer whose envelope the listener sets, or the
/// refusal the caller gets. Set on a listener with [`crate::listen::PeerListener::with_keys`].
pub type Giver = Arc<
    dyn Fn(Caller) -> BoxFuture<'static, Result<ControllerKeysReply, tonic::Status>> + Send + Sync,
>;

/// Why [`take`] got no keys.
#[derive(Debug, thiserror::Error)]
pub enum TakeError {
    #[error("no leader known")]
    NoLeader,
    /// This member leads: it holds the keys already, or none can give them.
    #[error("this member is the leader")]
    Leading,
    #[error(transparent)]
    Call(#[from] CallError),
}

/// Asks the member this replica takes for the leader for the keys a leader needs, within `wait`:
/// its answer, not checked yet (its owner checks the keys before it writes them).
pub async fn take(
    dialer: &Dialer,
    store: &Store,
    wait: Duration,
) -> Result<ControllerKeysReply, TakeError> {
    let leader = store
        .raft()
        .metrics()
        .borrow_watched()
        .current_leader
        .ok_or(TakeError::NoLeader)?;
    if leader == store.id() {
        return Err(TakeError::Leading);
    }
    let mut client =
        ClusterClient::new(dialer.channel(leader)?).max_decoding_message_size(MAX_REPLY_BYTES);
    let envelope = dialer.envelope(leader);
    let sent = envelope.protocol;
    let mut req = Request::new(ControllerKeysRequest {
        envelope: Some(envelope),
    });
    req.set_timeout(wait);
    let answer = tokio::time::timeout(wait, client.take_controller_keys(req))
        .await
        .map_err(|_| CallError::Timeout(leader))?
        .map_err(|s| CallError::status(leader, &s));
    if let Err(e) = &answer {
        dialer.report(e);
    }
    let reply = answer?.into_inner();
    dialer.check_answer(leader, sent, reply.envelope.as_ref())?;
    Ok(reply)
}
