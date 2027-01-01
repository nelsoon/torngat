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
use torngat_store::{NodeId, StoreError};

use crate::Seam;
use crate::bounds::{CALL_WITHIN, PROJECT_ENDS};
use crate::server::operations::{project_end, uid_new};
use crate::server::{SecondForm, passed_on, write_answer};
use crate::wire::{self, Wire, WireError};

/// The controllers whose uids are kept apart at once. Past this those of controllers that vote no
/// more are forgotten, then, as ids only go up, the oldest member's; a create of its that names one
/// asks another.
pub(crate) const MEMBERS: usize = 16;

/// The quota reads of all the other controllers together: half of the customers' places
/// ([`crate::ledger::CUSTOMERS`]), so that they leave this controller's own customers the rest.
pub(crate) const QUOTA_USES: usize = crate::ledger::CUSTOMERS / 2;

/// More than the writes and operations that the peer listener lets run at once: not a bound on them,
/// but what the close of the desk takes whole.
const RUNNING: u32 = 1 << 16;

/// The refusal of a call that found the desk open and came once it closed: the text of
/// `torngat_peer::Refusal::NotServing`, by which its sender knows that nothing was done, and asks again.
const NOT_SERVED: &str = "this controller's services do not run now";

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
    pub(crate) project_ends: Arc<Semaphore>,
    /// [`QUOTA_USES`] for all of them together.
    pub(crate) quota_uses: Semaphore,
    /// One of [`RUNNING`] is held while a write or an operation runs; closed once they ended.
    running: Semaphore,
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
            quota_uses: Semaphore::new(QUOTA_USES),
            running: Semaphore::new(RUNNING as usize),
        })
    }

    /// The handle of the calls that `member` passes on.
    fn handle(&self, member: NodeId) -> Seam {
        let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        if !members.contains_key(&member) && members.len() >= MEMBERS {
            let voters = self.seam.view().group().voters;
            members.retain(|id, _| voters.contains(id));
            if members.len() >= MEMBERS {
                members.pop_first();
            }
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
        // What the close of the desk waits for. A call that found the desk open and comes here once it
        // closed is not made.
        let _running = match call {
            Call::UidNew(_) => None,
            _ => Some(
                self.running
                    .try_acquire()
                    .map_err(|_| Status::unavailable(NOT_SERVED))?,
            ),
        };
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
                // As when the customers' places are taken.
                let used = match self.quota_uses.try_acquire() {
                    Ok(_place) => seam.quota_use(&scope, ask).await,
                    Err(_) => Err(StoreError::Unavailable.into()),
                };
                Answer::Quota(used.to_wire())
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

impl Open {
    /// Closes the desk now; then waits for the writes and operations still running, also those whose
    /// caller went away, at most [`CALL_WITHIN`], as the socket's server does when it stops.
    pub fn close(self) -> impl Future<Output = ()> + Send {
        let answers = self.0.answers();
        drop(self);
        async move {
            let Some(answers) = answers else { return };
            let all = answers.running.acquire_many(RUNNING);
            let ended = tokio::time::timeout(CALL_WITHIN, all).await.is_ok();
            answers.running.close();
            if !ended {
                tracing::warn!(
                    "stopped with calls of other controllers still running: they end on their own"
                );
            }
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.set(None);
    }
}
