//! The leader's side of the calls that another controller passes on for its customers' API
//! (`Customers.PassOn` of `peer.proto`; the peer transport takes them in, `torngat_peer::customers`).
//!
//! Each is answered as the same call of this controller's own customers' socket: on a handle of the
//! first form of [`crate::Caller::Tenant`], so under that caller's lists and rules, and by the code of the
//! socket's server. Nothing is passed on from here: on a replica that does not lead, the store's own
//! refusal (`NotLeader`) is the answer.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use prost::Message;
use tokio::sync::Semaphore;
use tonic::Status;
use torngat_proto::peer::v1::customers_reply::Answer;
use torngat_proto::peer::v1::customers_request::Call;
use torngat_proto::seam::max_bytes;
use torngat_store::NodeId;

use crate::Seam;
use crate::bounds::PROJECT_ENDS;
use crate::server::operations::{project_end, uid_new};
use crate::server::{SecondForm, passed_on, write_answer};
use crate::wire::{self, Wire, WireError};

/// The controllers whose uids are kept apart at once. A cluster has few voters, and ids only go up:
/// past this the oldest member's are forgotten, and a create of its that names one asks another.
const MEMBERS: usize = 16;

/// Whether `call` is within its message's bound on the socket, which the seam's codec checks there.
fn is_within_its_bound(call: &Call) -> bool {
    fn within<M: Message + 'static>(m: &M) -> bool {
        max_bytes::<M>().is_some_and(|most| m.encoded_len() <= most)
    }
    match call {
        Call::Put(m) => within(m),
        Call::Delete(m) => within(m),
        Call::Transact(m) => within(m),
        Call::UidNew(m) => within(m),
        Call::ProjectEnd(m) => within(m),
        Call::QuotaUse(m) => within(m),
        Call::ProviderSealSecret(m) => within(m),
    }
}

/// What answers the calls passed on by the other controllers.
#[derive(Debug)]
pub struct Answers {
    seam: Seam,
    /// The handle of each controller that passed one on.
    members: Mutex<BTreeMap<NodeId, Seam>>,
    /// [`PROJECT_ENDS`] for all of them together, beside the socket's own.
    project_ends: Arc<Semaphore>,
}

impl Answers {
    /// On what `seam` is on, whoever's handle it is: the calls are the customers' caller's. It must be
    /// of the first form, which checks.
    pub fn new(seam: &Seam) -> Result<Self, SecondForm> {
        if seam.client().is_some() {
            return Err(SecondForm);
        }
        Ok(Self {
            seam: seam.clone(),
            members: Mutex::default(),
            project_ends: Arc::new(Semaphore::new(PROJECT_ENDS)),
        })
    }

    /// The handle of the calls that `member` passes on.
    fn handle(&self, member: NodeId) -> Seam {
        let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        if !members.contains_key(&member) && members.len() >= MEMBERS {
            members.pop_first();
        }
        let new = || self.seam.for_customers_elsewhere();
        members.entry(member).or_insert_with(new).clone()
    }

    /// The answer to `call`, which the controller `member` passed on. A refusal as a status is of a
    /// call that was not made: nothing was done.
    pub async fn answer(&self, member: NodeId, call: Call) -> Result<Answer, Status> {
        let seam = self.handle(member);
        let path = call.path();
        let mut may = passed_on(seam.caller()).iter().flat_map(|l| l.iter());
        if !may.any(|p| *p == path) {
            return Err(Status::permission_denied("a call that is not passed on"));
        }
        if !is_within_its_bound(&call) {
            return Err(Status::invalid_argument("a call over its bound"));
        }
        let invalid = |e: WireError| Status::invalid_argument(e.to_string());
        Ok(match call {
            Call::Put(m) => {
                let (key, value, precondition) = wire::put_from_wire(m).map_err(invalid)?;
                Answer::Written(write_answer(seam.put(key, value, precondition).await))
            }
            Call::Delete(m) => {
                let (key, precondition) = wire::delete_from_wire(m).map_err(invalid)?;
                Answer::Written(write_answer(seam.delete(key, precondition).await))
            }
            Call::Transact(m) => {
                let txn = wire::transact_from_wire(m).map_err(invalid)?;
                Answer::Written(write_answer(seam.transact(txn).await))
            }
            Call::UidNew(_) => Answer::Uid(uid_new(&seam).await),
            Call::ProjectEnd(m) => {
                let of = Wire::from_wire(m).map_err(invalid)?;
                let place = self.project_ends.clone().try_acquire_owned().ok();
                Answer::Done(project_end(seam, of, place).await)
            }
            Call::QuotaUse(m) => {
                let (scope, ask) = Wire::from_wire(m).map_err(invalid)?;
                Answer::Quota(seam.quota_use(&scope, ask).await.to_wire())
            }
            Call::ProviderSealSecret(m) => {
                let (at, secret, by, proof) = Wire::from_wire(m).map_err(invalid)?;
                let sealed = seam.seal_provider_secret(&at, &secret, &by, proof).await;
                Answer::Done(sealed.to_wire())
            }
        })
    }
}

/// Where the peer listener, which runs for the whole life of the controller program, finds who
/// answers: nobody while the controller's services do not run. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct Desk(Arc<RwLock<Option<Arc<Answers>>>>);

/// A [`Desk`] with somebody at it, until this is dropped.
#[derive(Debug)]
#[must_use = "the desk closes when this is dropped"]
pub struct Open(Desk);

impl Desk {
    /// Has `answers` answer until the returned value is dropped.
    pub fn open(&self, answers: Answers) -> Open {
        self.set(Some(Arc::new(answers)));
        Open(self.clone())
    }

    /// Who answers now.
    pub fn answers(&self) -> Option<Arc<Answers>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, answers: Option<Arc<Answers>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = answers;
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.set(None);
    }
}
