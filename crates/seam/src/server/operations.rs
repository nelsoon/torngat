//! The seam's server, `Operations` service (#144 S2-5c): each operation a call of the handle's
//! method of the same name, for the serving caller only (the gate refuses any other before the
//! body).
//!
//! Each runs to its end in a task of its own and holds its place among the calls in flight until
//! its answer is sent, also when its caller went away (Q413 a): a join, a removal or a key's
//! release is never cut half-done by a caller that left. A refusal is inside the answer
//! (`OpFailure`), never a status: `FAILED_PRECONDITION` is the protocol number's refusal only,
//! which the client takes as a fault its program ends on
//! (`no_operation_answers_failed_precondition_as_a_status`). An answer that holds a volume's key
//! erases it when dropped, sent or not (`torngat_proto::seam::v1::VolumeKeyAnswer`).
//!
//! `Backup.Make` is one at a time on the socket ([`crate::bounds::BACKUPS`]): a second is
//! answered `failed { conflict }` with the API's own text ([`crate::BACKUP_BUSY`]). It holds a
//! full reading's place too, and both until its last chunk is sent, and a place among the
//! running calls until it ends. Its answer's head is sent at once and its parts as the backup is
//! made ([`crate::bounds::BACKUP_PARTS_QUEUED`] waiting at most), so that the call's time bound,
//! which ends at the head, does not cut a backup; it runs to its end when its caller went away.
//! A part that waits longer than that bound to be queued (a caller that does not read) ends the
//! sending: the parts queued are dropped, the answer ends when it is next read, and the backup's
//! places are given back then. The answer holds a place among its connection's calls until it is
//! dropped, so that answers left unread are bounded with the calls in flight.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::Receiver;
use tonic::{Request, Response, Status};
use torngat_api::{Name, Scope};
use torngat_proto::seam::v1;
use uuid::Uuid;

use super::{Server, conn, invalid, place};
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

    async fn node_renewal_token(
        &self,
        r: Request<v1::RenewalTokenRequest>,
    ) -> Result<Response<v1::RenewalTokenAnswer>, Status> {
        self.op(r, Wire::from_wire, |seam, (node, record)| async move {
            seam.renewal_token(&node, record).await.to_wire()
        })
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
            |seam, (node, caller, (scope, name, uid))| async move {
                seam.volume_key(node, caller, scope, name, uid)
                    .await
                    .to_wire()
            },
        )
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
            return Ok(Response::new(Parts::new(rx, Arc::new(()), call)));
        };
        let reading = place(&self.0.readings, "full readings")?;
        let running = self.0.running()?;
        // Held by the task until it ends and by the answer's queue until its last part is read.
        let places: Arc<dyn Send + Sync> = Arc::new((backup, reading));
        let parts = Parts::new(rx, places.clone(), call);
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
            let made = seam.make_backup().await;
            for part in wire::backup_parts(made) {
                if tx.send_timeout(Ok(part), within).await.is_err() {
                    // The caller went away, or does not read: the backup was made all the same;
                    // its queue (the parts waiting) and its places are not kept for a reader
                    // that never comes.
                    given_up(&queue);
                    break;
                }
            }
            drop((running, places));
        });
        Ok(Response::new(parts))
    }
}

/// What a backup's answer reads from: the parts its task queues and the backup's places, until
/// the task gives up on a reader that does not read (then nothing).
pub(super) type Queue = Mutex<
    Option<(
        Receiver<Result<v1::BackupPart, Status>>,
        Arc<dyn Send + Sync>,
    )>,
>;

/// `Backup.Make`'s answer: the parts of its queue, and the end once the queue is gone. It holds
/// a place among its connection's calls until it is dropped.
pub(super) struct Parts {
    queue: Arc<Queue>,
    _call: OwnedSemaphorePermit,
}

impl Parts {
    fn new(
        rx: Receiver<Result<v1::BackupPart, Status>>,
        places: Arc<dyn Send + Sync>,
        call: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            queue: Arc::new(Mutex::new(Some((rx, places)))),
            _call: call,
        }
    }
}

/// The queue of an answer, dropped: its parts and the backup's places go now, and the answer
/// ends when it is next read. Nothing if the answer itself is gone.
fn given_up(queue: &Weak<Queue>) {
    if let Some(q) = queue.upgrade() {
        q.lock().unwrap_or_else(PoisonError::into_inner).take();
    }
}

impl tokio_stream::Stream for Parts {
    type Item = Result<v1::BackupPart, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            Some((rx, _)) => rx.poll_recv(cx),
            None => Poll::Ready(None),
        }
    }
}
