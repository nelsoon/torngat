//! The calls of the customers' API that only the leader can answer, passed on to it by a controller
//! that does not lead (`Customers.PassOn`, #571).
//!
//! **On the leader** the gate takes one only from a voter whose record is a controller's, in a class
//! of its own ([`crate::MAX_CUSTOMERS_PER_MEMBER`]), and the listener's [`Answerer`]
//! (`torngat_seam::passed_on`) answers it under the lists and rules of the customers' socket. A call
//! that writes runs to its end also when its caller went away, and keeps its place until then. The
//! leader passes nothing on.
//!
//! **On the controller that asks** ([`Sender`]) a call is sent at most twice, both within
//! [`crate::PASS_ON_WITHIN`], and the second time only when it is certain that the first did
//! nothing: the member asked said that it does not lead (then to the leader it names), its class is
//! full, its services do not run or it cannot read its member records, or no connection to it was
//! made. After any other failure the call may have been made, and it is not sent again
//! ([`NotAnswered::Unknown`]). That is also said of a call that never left: one that still waits for
//! its connection when its time is over (a handshake that hangs) looks here as one without an answer.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tonic::{Code, Request, Response, Status};
use torngat_proto::peer::v1::customers_client::CustomersClient;
pub use torngat_proto::peer::v1::customers_reply::Answer;
pub use torngat_proto::peer::v1::customers_request::Call;
use torngat_proto::peer::v1::customers_server::Customers;
use torngat_proto::peer::v1::{CustomersReply, CustomersRequest};
use torngat_proto::seam::{SEAM_PROTOCOL, v1 as seam};
use torngat_store::{NodeId, Store};

use crate::auth::{Authority, Caller, Place, Refusal};
use crate::dial::{CallError, Dialer, Lane};
use crate::listen::Stats;
use crate::service::{caller, refused};
use crate::{LogLimit, MAX_CUSTOMERS_PER_MEMBER, MAX_REPLY_BYTES, PASS_ON_WITHIN};

/// How long the sender waits before it sends a call again to a member that had no room for it, or
/// that it could not reach.
pub(crate) const AGAIN_AFTER: Duration = Duration::from_millis(100);

/// What a listener answers a customers' call with: the member that passed it on, as the gate admitted
/// it, and the call. A status is a refusal of a call that was not made.
pub type Answerer =
    Arc<dyn Fn(Caller, Call) -> BoxFuture<'static, Result<Answer, Status>> + Send + Sync>;

pub(crate) struct CustomersService {
    authority: Arc<Authority>,
    stats: Arc<Stats>,
    log: LogLimit,
    answerer: Option<Answerer>,
}

impl CustomersService {
    pub(crate) fn new(
        authority: Arc<Authority>,
        stats: Arc<Stats>,
        answerer: Option<Answerer>,
    ) -> Self {
        Self {
            authority,
            stats,
            log: LogLimit::default(),
            answerer,
        }
    }

    /// The envelope and the seam's protocol number checked, then the answerer's answer.
    async fn answer(
        &self,
        req: Request<CustomersRequest>,
    ) -> Result<Response<CustomersReply>, Status> {
        let caller = caller(&req)?;
        let Some(answerer) = &self.answerer else {
            return Err(Refusal::UnknownCall.status());
        };
        let place = req.extensions().get::<Place>().cloned();
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        if msg.seam_protocol != SEAM_PROTOCOL {
            return Err(Status::failed_precondition(format!(
                "this controller takes customers' calls of seam protocol {SEAM_PROTOCOL} only"
            )));
        }
        let call = msg
            .call
            .ok_or_else(|| Status::invalid_argument("no call is passed on"))?;
        tracing::debug!(
            member = caller.id,
            call = call.path(),
            "a customers' call passed on by another controller"
        );
        let envelope = self.authority.answer(&caller, protocol);
        // As on the customers' socket: what gives a uid stops when its caller goes away, and every
        // other call runs to its end.
        let stops = matches!(call, Call::UidNew(_));
        let answer = answerer(caller, call);
        let answer = if stops {
            answer.await
        } else {
            let to_its_end = tokio::spawn(async move {
                let _place = place;
                answer.await
            });
            to_its_end
                .await
                .map_err(|_| Status::internal("a call's task failed"))?
        };
        Ok(Response::new(CustomersReply {
            envelope: Some(envelope),
            answer: Some(answer?),
        }))
    }
}

#[tonic::async_trait]
impl Customers for CustomersService {
    async fn pass_on(
        &self,
        req: Request<CustomersRequest>,
    ) -> Result<Response<CustomersReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }
}

/// Why a call passed on has no answer. Its text names no secret and nothing of the call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotAnswered {
    /// It was not made, and nothing of it will be.
    #[error("not made: {0}")]
    NotMade(NotMade),
    /// It may have been made, or may still be.
    #[error("it may have been made: {0}")]
    Unknown(CallError),
}

/// Why a call was certainly not made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotMade {
    #[error("no leader is known now")]
    NoLeader,
    #[error("this member leads: its own store answers")]
    Leading,
    #[error("too many customers' calls are passed on now")]
    TooMany,
    /// Before it was sent, or the member's refusal of a call it did not make.
    #[error(transparent)]
    Call(#[from] CallError),
    /// The same, of a member that may take it in a moment: it has no room now, its services do not
    /// run, it cannot read its member records, or no connection to it was made.
    #[error(transparent)]
    NotNow(CallError),
}

/// Passes customers' calls on to the leader, as this member.
#[derive(Debug)]
pub struct Sender {
    dialer: Arc<Dialer>,
    store: Store,
    /// As many as the leader's gate takes from this member.
    places: Semaphore,
}

impl Sender {
    pub fn new(dialer: Arc<Dialer>, store: Store) -> Self {
        Self {
            dialer,
            store,
            places: Semaphore::new(MAX_CUSTOMERS_PER_MEMBER),
        }
    }

    /// The leader's answer to `call`. An answer can say that the member asked does not lead: nothing
    /// was done then.
    pub async fn pass_on(&self, call: Call) -> Result<Answer, NotAnswered> {
        let deadline = Instant::now() + PASS_ON_WITHIN;
        let _place = self
            .places
            .try_acquire()
            .map_err(|_| NotAnswered::NotMade(NotMade::TooMany))?;
        let leader = self.leader().map_err(NotAnswered::NotMade)?;
        let first = self.send(leader, call.clone(), deadline).await;
        let named = match &first {
            Ok(answer) => match not_leader(answer) {
                Some(Some(named)) => Some(named),
                _ => return first,
            },
            Err(NotAnswered::NotMade(NotMade::NotNow(_))) => None,
            Err(_) => return first,
        };
        // A leader just named may not know of its lead yet.
        tokio::time::sleep(AGAIN_AFTER).await;
        let to = match named {
            Some(named) => named,
            None => match self.leader() {
                Ok(leader) => leader,
                Err(NotMade::Leading) => return Err(NotAnswered::NotMade(NotMade::Leading)),
                Err(_) => return first,
            },
        };
        self.send(to, call, deadline).await
    }

    /// The leader that this replica knows of, another member.
    fn leader(&self) -> Result<NodeId, NotMade> {
        let leader = self
            .store
            .raft()
            .metrics()
            .borrow_watched()
            .current_leader
            .ok_or(NotMade::NoLeader)?;
        if leader == self.store.id() {
            return Err(NotMade::Leading);
        }
        Ok(leader)
    }

    /// Sends `call` to the member `to`, once.
    async fn send(&self, to: NodeId, call: Call, deadline: Instant) -> Result<Answer, NotAnswered> {
        let channel = self
            .dialer
            .channel_of(to, Lane::Customers)
            .map_err(|e| NotAnswered::NotMade(e.into()))?;
        let envelope = self.dialer.envelope(to);
        let sent = envelope.protocol;
        let mut req = Request::new(CustomersRequest {
            envelope: Some(envelope),
            seam_protocol: SEAM_PROTOCOL,
            call: Some(call),
        });
        req.set_timeout(deadline.saturating_duration_since(Instant::now()));
        let mut client = CustomersClient::new(channel).max_decoding_message_size(MAX_REPLY_BYTES);
        let reply = tokio::time::timeout_at(deadline, client.pass_on(req))
            .await
            .map_err(|_| NotAnswered::Unknown(CallError::Timeout(to)))?
            .map_err(|s| self.failed(to, &s))?
            .into_inner();
        self.dialer
            .check_answer(to, sent, reply.envelope.as_ref())
            .map_err(NotAnswered::Unknown)?;
        let answer = reply
            .answer
            .ok_or(NotAnswered::Unknown(CallError::Answer(to, "no answer")))?;
        // This member leads now: its own store answers, not a call to itself.
        if not_leader(&answer) == Some(Some(self.store.id())) {
            return Err(NotAnswered::NotMade(NotMade::Leading));
        }
        Ok(answer)
    }

    /// What the status `s` of the member `to` says of the call.
    fn failed(&self, to: NodeId, s: &Status) -> NotAnswered {
        let e = CallError::status(to, s);
        self.dialer.report(&e);
        // The gate gives the first two before it reads the body, and the last is the desk's.
        let refused = [
            Refusal::BusyCustomers,
            Refusal::Unavailable,
            Refusal::NotServing,
        ];
        if refused.iter().any(|refusal| is(s, refusal)) || never_connected(s) {
            return NotAnswered::NotMade(NotMade::NotNow(e));
        }
        match s.code() {
            // Made here, of a stream that broke.
            _ if s.source().is_some() => NotAnswered::Unknown(e),
            // What the listener refuses a call with before it makes it, and never after.
            Code::Unauthenticated
            | Code::PermissionDenied
            | Code::Unimplemented
            | Code::FailedPrecondition
            | Code::InvalidArgument => NotAnswered::NotMade(NotMade::Call(e)),
            _ => NotAnswered::Unknown(e),
        }
    }
}

/// Whether `s` is the listener's `refusal`: its code and fixed text, as HTTP/2 and tonic give the
/// same codes for reasons of their own.
fn is(s: &Status, refusal: &Refusal) -> bool {
    let want = refusal.status();
    s.code() == want.code() && s.message() == want.message()
}

/// Whether `s` says that no connection was made for the call, so that none of it was sent.
fn never_connected(s: &Status) -> bool {
    let mut source = s.source();
    while let Some(e) = source {
        if e.is::<tonic::ConnectError>() {
            return true;
        }
        source = e.source();
    }
    false
}

/// `Some` when `answer` says that the member asked does not lead, with the leader it names, if any.
/// The store says so only of what it did not do.
fn not_leader(answer: &Answer) -> Option<Option<NodeId>> {
    use seam::{op_answer, op_failure, quota_use_answer, uid_new_answer, write_answer};
    let of_operation = |f: &seam::OpFailure| match &f.kind {
        Some(op_failure::Kind::Store(s)) => s.kind.clone(),
        _ => None,
    };
    let kind = match answer {
        Answer::Written(a) => match &a.answer {
            Some(write_answer::Answer::Failed(f)) => f.kind.clone(),
            _ => None,
        },
        Answer::Uid(a) => match &a.answer {
            Some(uid_new_answer::Answer::Failed(f)) => f.kind.clone(),
            _ => None,
        },
        Answer::Done(a) => match &a.answer {
            Some(op_answer::Answer::Failed(f)) => of_operation(f),
            _ => None,
        },
        Answer::Quota(a) => match &a.answer {
            Some(quota_use_answer::Answer::Failed(f)) => of_operation(f),
            _ => None,
        },
    };
    match kind? {
        seam::store_failure::Kind::NotLeader(n) => Some(n.leader),
        _ => None,
    }
}
