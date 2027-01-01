//! The seam's server, `Operations` service (#144 S2-5c): each operation a call of the handle's
//! method of the same name, for the callers whose list has it (the gate refuses any other before
//! the body).
//!
//! Each runs to its end in a task of its own and holds its place among the calls in flight until
//! its answer is sent, also when its caller went away (Q413 a): a join, a removal or a key's
//! release is never cut half-done by a caller that left. A refusal is inside the answer
//! (`OpFailure`), never a status: `FAILED_PRECONDITION` is the gate's refusal of the protocol
//! number or of the store only, which the client takes as a fault its program ends on
//! (`no_operation_answers_failed_precondition_as_a_status`). An answer that holds a volume's key
//! erases it when dropped, sent or not (`torngat_proto::seam::v1::VolumeKeyAnswer`), and so
//! does one that holds a provider's client secret.
//!
//! The eight of S2-3c (#144 S2-5d: the six on member records, `AdminKeys.Replace`, `Level.Hold`)
//! are plain functions of the handle like the three of S2-2: no rule and no list here, and no time
//! taken from the request (the handle stamps the controller program's clock).
//!
//! `Backup.Make` is one at a time on the socket ([`crate::bounds::BACKUPS`]): a second is
//! answered `failed { conflict }` with the API's own text ([`crate::BACKUP_BUSY`]). Its task holds
//! that place, a full reading's and one among the running calls until every part has left its
//! queue for the transport, or it ends otherwise (its caller went away, the backup panicked).
//! Its answer's head is sent at once and its parts as the backup is made
//! ([`crate::bounds::BACKUP_PARTS_QUEUED`] queued at most), so that the call's time bound, which
//! ends at the head, does not cut a backup; it runs to its end when its caller went away. A part
//! not queued within that bound, or the last parts not taken from the queue within that bound
//! more (each part has its own: no bound on the whole; a caller that does not read), end the
//! sending: the parts queued are dropped, the answer ends when it is next read
//! (or at once, if it is being read), and the task gives the places back. The answer holds only
//! a place among its connection's calls until it is dropped, so that answers left unread are
//! bounded with the calls in flight.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::Receiver;
use tonic::{Request, Response, Status};
use torngat_api::{Name, Scope};
use torngat_proto::seam::v1;
use uuid::Uuid;

use super::{Server, conn, holding, invalid, place};
use crate::bounds::BACKUP_PARTS_QUEUED;
use crate::wire::{self, Wire, WireError};
use crate::{OpError, Seam};

/// The `Operations` service, each call a call of the handle.
pub(super) struct Ops(pub(super) Arc<Server>);

impl Ops {
    /// Decodes `r` with `decode` (`INVALID_ARGUMENT` when it does not convert), then runs `op` on
    /// the handle to its end ([`to_its_end`]).
    async fn op<M, A, T, Fut>(
        &self,
        r: Request<M>,
        decode: impl FnOnce(M) -> Result<A, WireError>,
        op: impl FnOnce(Seam, A) -> Fut,
    ) -> Result<Response<T>, Status>
    where
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = conn(&r)?;
        let args = decode(r.into_inner()).map_err(invalid)?;
        // Boxed: an operation's future is deep (the store's calls under it), and each handler
        // would otherwise lay it out again.
        let call: std::pin::Pin<Box<dyn Future<Output = T> + Send>> =
            Box::pin(op(self.0.seam.clone(), args));
        self.0.to_its_end(&conn, call).await
    }
}

#[tonic::async_trait]
impl v1::operations_server::Operations for Ops {
    async fn volume_destroy_key(
        &self,
        r: Request<v1::VolumeRequest>,
    ) -> Result<Response<v1::OpAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (scope, name, uid): (Scope, Name, Uuid)| async move {
                seam.destroy_volume_key(&scope, &name, uid).await.to_wire()
            },
        )
        .await
    }

    async fn project_end(
        &self,
        r: Request<v1::ProjectEndRequest>,
    ) -> Result<Response<v1::OpAnswer>, Status> {
        let place = self.0.project_ends.clone().try_acquire_owned().ok();
        self.op(r, Wire::from_wire, |seam, of| project_end(seam, of, place))
            .await
    }

    /// It writes nothing: it stops when its caller goes away.
    async fn uid_new(
        &self,
        r: Request<v1::UidNewRequest>,
    ) -> Result<Response<v1::UidNewAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        Ok(holding(uid_new(&self.0.seam).await, place))
    }

    async fn node_renewal_token(
        &self,
        r: Request<v1::RenewalTokenRequest>,
    ) -> Result<Response<v1::RenewalTokenAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (node, record, proof)| async move {
                seam.renewal_token(&node, record, proof).await.to_wire()
            },
        )
        .await
    }

    async fn node_remove(
        &self,
        r: Request<v1::NodeRequest>,
    ) -> Result<Response<v1::OpAnswer>, Status> {
        self.op(r, wire::node_from_wire, |seam, node| async move {
            seam.remove_node(&node).await.to_wire()
        })
        .await
    }

    async fn node_renew_certificate(
        &self,
        r: Request<v1::RenewCertificateRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (node, caller, csr)| async move {
            seam.renew_certificate(node, caller, csr).await.to_wire()
        })
        .await
    }

    async fn member_first_certificates(
        &self,
        r: Request<v1::FirstCertificatesRequest>,
    ) -> Result<Response<v1::FirstCertificatesAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (node, cert, peer, controller)| async move {
                seam.first_certificates(node, cert, peer, controller)
                    .await
                    .to_wire()
            },
        )
        .await
    }

    async fn join_file_key(
        &self,
        r: Request<v1::FileKeyJoinRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, join| async move {
            seam.join_file_key(join).await.to_wire()
        })
        .await
    }

    async fn join_begin(
        &self,
        r: Request<v1::TpmJoinRequest>,
    ) -> Result<Response<v1::ChallengeAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, join| async move {
            seam.join_begin(join).await.to_wire()
        })
        .await
    }

    async fn join_finish(
        &self,
        r: Request<v1::TpmAnswerRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, answer| async move {
            seam.join_finish(answer).await.to_wire()
        })
        .await
    }

    async fn join_resume(
        &self,
        r: Request<v1::JoinResumeRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (node, csr, peer)| async move {
            seam.join_resume(node, csr, peer).await.to_wire()
        })
        .await
    }

    async fn join_renew_with_token(
        &self,
        r: Request<v1::RenewWithTokenRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (token, csr, peer)| async move {
            seam.join_renew_with_token(token, csr, peer).await.to_wire()
        })
        .await
    }

    async fn server_certificate(
        &self,
        r: Request<v1::ServerCertificateRequest>,
    ) -> Result<Response<v1::CertificateAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (role, csr)| async move {
            seam.server_certificate(role, csr).await.to_wire()
        })
        .await
    }

    async fn volume_key(
        &self,
        r: Request<v1::VolumeKeyRequest>,
    ) -> Result<Response<v1::VolumeKeyAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (node, caller, (scope, name, uid), epoch)| async move {
                seam.volume_key(node, caller, scope, name, uid, epoch)
                    .await
                    .to_wire()
            },
        )
        .await
    }

    async fn provider_seal_secret(
        &self,
        r: Request<v1::ProviderSealSecretRequest>,
    ) -> Result<Response<v1::OpAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (at, secret, by, proof)| async move {
                let sealed = seam.seal_provider_secret(&at, &secret, &by, proof).await;
                sealed.to_wire()
            },
        )
        .await
    }

    async fn provider_open_secret(
        &self,
        r: Request<v1::ProviderOpenSecretRequest>,
    ) -> Result<Response<v1::ProviderOpenSecretAnswer>, Status> {
        self.op(
            r,
            |m| wire::required(m.provider, "a provider"),
            |seam, at| async move { seam.open_provider_secret(at).await.to_wire() },
        )
        .await
    }

    async fn members_create(
        &self,
        r: Request<v1::MemberCreateRequest>,
    ) -> Result<Response<v1::MemberIdAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (node, kind, proof)| async move {
            seam.member_create(&node, kind, proof).await.to_wire()
        })
        .await
    }

    async fn members_mark_removing(
        &self,
        r: Request<v1::MemberKindRequest>,
    ) -> Result<Response<v1::MemberRecordAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (id, kind, proof)| async move {
            seam.member_mark_removing(id, kind, proof).await.to_wire()
        })
        .await
    }

    async fn members_renew(
        &self,
        r: Request<v1::MemberRenewRequest>,
    ) -> Result<Response<v1::MemberRenewAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (node, proof)| async move {
            seam.member_renew(&node, proof).await.to_wire()
        })
        .await
    }

    async fn members_set_address(
        &self,
        r: Request<v1::MemberAddressRequest>,
    ) -> Result<Response<v1::MemberRecordAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (id, address, proof)| async move {
                seam.member_set_address(id, address, proof).await.to_wire()
            },
        )
        .await
    }

    async fn members_make_controller(
        &self,
        r: Request<v1::MemberRequest>,
    ) -> Result<Response<v1::MemberRecordAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (id, proof)| async move {
            seam.member_make_controller(id, proof).await.to_wire()
        })
        .await
    }

    async fn members_end_wait(
        &self,
        r: Request<v1::MemberEndWaitRequest>,
    ) -> Result<Response<v1::MemberEndWaitAnswer>, Status> {
        self.op(
            r,
            Wire::from_wire,
            |seam, (node, id, ending, proof)| async move {
                seam.member_end_wait(&node, id, ending, proof)
                    .await
                    .to_wire()
            },
        )
        .await
    }

    async fn admin_keys_replace(
        &self,
        r: Request<v1::AdminKeysReplaceRequest>,
    ) -> Result<Response<v1::OpAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (keys, revision)| async move {
            seam.replace_admin_keys(&keys, revision).await.to_wire()
        })
        .await
    }

    async fn level_hold(
        &self,
        r: Request<v1::LevelHoldRequest>,
    ) -> Result<Response<v1::LevelAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (hold, proof)| async move {
            seam.set_level_hold(hold, proof).await.to_wire()
        })
        .await
    }

    async fn scheduler_state(
        &self,
        r: Request<v1::SchedulerStateRequest>,
    ) -> Result<Response<v1::SchedulerStateAnswer>, Status> {
        self.op(
            r,
            |_| Ok(()),
            |seam, ()| async move { seam.scheduler_state().await.to_wire() },
        )
        .await
    }

    async fn quota_use(
        &self,
        r: Request<v1::QuotaUseRequest>,
    ) -> Result<Response<v1::QuotaUseAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (scope, ask)| async move {
            seam.quota_use(&scope, ask).await.to_wire()
        })
        .await
    }

    type BackupMakeStream = Parts;

    async fn backup_make(&self, r: Request<v1::BackupRequest>) -> Result<Response<Parts>, Status> {
        let call = place(&conn(&r)?.calls, "calls")?;
        let (tx, rx) = tokio::sync::mpsc::channel(BACKUP_PARTS_QUEUED);
        let Ok(backup) = self.0.backups.clone().try_acquire_owned() else {
            // One part, which the queue has room for.
            let busy = Err(OpError::Conflict(crate::BACKUP_BUSY.into()));
            for part in wire::backup_parts(busy) {
                let _ = tx.try_send(Ok(part));
            }
            return Ok(Response::new(Parts::new(rx, call)));
        };
        let reading = place(&self.0.readings, "full readings")?;
        let running = self.0.running()?;
        let parts = Parts::new(rx, call);
        let queue = Arc::downgrade(&parts.queue);
        #[cfg(test)]
        {
            *self
                .0
                .last_backup
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = queue.clone();
        }
        let seam = self.0.seam.clone();
        let within = self.0.call_within;
        tokio::spawn(async move {
            // The places: the task's alone, so that they go with it, also when it panics.
            let _places = (backup, reading, running);
            let made = seam.make_backup().await;
            let mut taken = true;
            for part in wire::backup_parts(made) {
                if tx.send_timeout(Ok(part), within).await.is_err() {
                    taken = false;
                    break;
                }
            }
            // Every part out of the queue: all of its room free again, within the same bound.
            if taken {
                let all = tokio::time::timeout(within, tx.reserve_many(BACKUP_PARTS_QUEUED));
                taken = matches!(all.await, Ok(Ok(_)));
            }
            if !taken {
                // The caller went away, or does not read: the backup was made all the same; its
                // parts waiting are not kept for a reader that never comes.
                given_up(&queue);
            }
        });
        Ok(Response::new(parts))
    }
}

/// `Project.End` on `seam`, with its `place` among those running, if there was one for it: held until
/// it ends, also when its caller went away.
pub(crate) async fn project_end(
    seam: Seam,
    (scope, uid, marked): (Scope, Uuid, u64),
    place: Option<OwnedSemaphorePermit>,
) -> v1::OpAnswer {
    let Some(_place) = place else {
        let busy = OpError::Conflict(crate::operations::PROJECT_END_BUSY.into());
        return Err::<(), _>(busy).to_wire();
    };
    seam.end_project(&scope, uid, marked).await.to_wire()
}

/// `Uid.New` on `seam`.
pub(crate) async fn uid_new(seam: &Seam) -> v1::UidNewAnswer {
    use v1::uid_new_answer::Answer;
    v1::UidNewAnswer {
        answer: Some(match seam.issue_uid().await {
            Ok(uid) => Answer::Uid(uid.to_wire()),
            Err(e) => Answer::Failed(e.to_wire()),
        }),
    }
}

/// What a backup's answer reads from: the parts its task queues, until the task gives up on a
/// reader that does not read (then nothing), and the reader waiting on it, to wake it then.
pub(super) struct Waiting {
    pub(super) parts: Option<Receiver<Result<v1::BackupPart, Status>>>,
    reader: Option<Waker>,
}

pub(super) type Queue = Mutex<Waiting>;

/// `Backup.Make`'s answer: the parts of its queue, and the end once the queue is gone. It holds
/// a place among its connection's calls until it is dropped.
pub(super) struct Parts {
    pub(super) queue: Arc<Queue>,
    _call: OwnedSemaphorePermit,
}

impl Parts {
    pub(super) fn new(
        rx: Receiver<Result<v1::BackupPart, Status>>,
        call: OwnedSemaphorePermit,
    ) -> Self {
        let waiting = Waiting {
            parts: Some(rx),
            reader: None,
        };
        Self {
            queue: Arc::new(Mutex::new(waiting)),
            _call: call,
        }
    }
}

/// The queue of an answer, dropped: its parts go now, and the answer ends when it is next read,
/// or at once if its reader waits on it. Nothing if the answer itself is gone.
pub(super) fn given_up(queue: &Weak<Queue>) {
    let Some(q) = queue.upgrade() else {
        return;
    };
    let reader = {
        let mut waiting = q.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.parts = None;
        waiting.reader.take()
    };
    if let Some(reader) = reader {
        reader.wake();
    }
}

impl tokio_stream::Stream for Parts {
    type Item = Result<v1::BackupPart, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut waiting = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(parts) = waiting.parts.as_mut() else {
            return Poll::Ready(None);
        };
        let next = parts.poll_recv(cx);
        if next.is_pending() {
            // Woken by a part, or by the task giving up (`given_up`).
            waiting.reader = Some(cx.waker().clone());
        }
        next
    }
}
