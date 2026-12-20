//! The seam's client, `Operations` service (#144 S2-5c): the controller program's operations as
//! the handle gives them, each over the socket.
//!
//! - **A lost answer is an unknown outcome**: a status in place of the answer, a lost connection,
//!   or an answer that decodes but does not convert, is `OpError::Store(StoreError::Unavailable)`,
//!   never a refusal and never done; `Volume.Key`'s counts 2 writes, the most it can have made
//!   (Q384 a: the node is charged them), also when the call never left (a connection lost before
//!   it was sent): the client cannot tell the two apart.
//! - **An operation holds its place until it ends**, in a task of its own, also when its caller
//!   goes away, as a write does.
//! - **A request over its message's bound** is refused without being sent ([`OpError::Invalid`],
//!   [`TOO_LARGE`]). The join endpoint bounds its messages below it (16 KiB each, the boot event
//!   log's below its own bound), so a join never meets it; the control service bounds a CSR or a
//!   certificate's DER only by its transport's 4 MiB, so one over 64 KiB (no real one is) is
//!   refused here with this text, where in one process the operation would refuse it with its own.
//! - **`Backup.Make`** takes a full reading's place; its chunks must add up to the length
//!   announced, or the answer is lost (a backup crosses whole or not at all).

use std::future::Future;
use std::net::SocketAddr;

use tonic::{Response, Status};
use torngat_api::{Name, Scope};
use torngat_pki::{RenewalTokenRecord, ServerRole};
use torngat_proto::seam::v1;
use uuid::Uuid;

use super::{Client, OpsRpc, StoreError, over_bound, place};
use crate::wire::{BackupFirst, Wire, backup_first};
use crate::{
    BackupFuture, BackupOperations, Certificate, Challenge, FileKeyJoin, FirstCertificates,
    KeyFuture, OpError, OpFuture, Operations, PlatformKeyOperations, Secret, TpmAnswer, TpmJoin,
    VolumeKeyAnswer,
};

/// What a request over its bound is refused with, unsent.
const TOO_LARGE: &str = "a request too large for the controller program";

/// The unknown outcome of an operation.
fn lost() -> OpError {
    OpError::Store(StoreError::Unavailable)
}

impl Client {
    fn ops(&self) -> OpsRpc {
        self.0.ops.clone()
    }

    /// Sends `request` with `send` to its end ([`Client::to_its_end`]) and converts its answer.
    async fn operation<R, M, T, F, Fut>(&self, request: R, send: F) -> Result<T, OpError>
    where
        R: prost::Message + 'static,
        M: Send + 'static,
        Result<T, OpError>: Wire<Message = M>,
        F: FnOnce(OpsRpc, R) -> Fut,
        Fut: Future<Output = Result<Response<M>, Status>> + Send + 'static,
    {
        if over_bound(&request) {
            return Err(OpError::Invalid(TOO_LARGE.into()));
        }
        let place = self.call_place().await.map_err(OpError::Store)?;
        let answer = self
            .to_its_end(place, send(self.ops(), request))
            .await
            .map_err(|_| lost())?;
        <Result<T, OpError>>::from_wire(answer).unwrap_or_else(|_| Err(lost()))
    }

    /// `Volume.DestroyKey`, as [`crate::Seam::destroy_volume_key`].
    pub async fn destroy_volume_key(
        &self,
        scope: &Scope,
        name: &Name,
        uid: Uuid,
    ) -> Result<(), OpError> {
        let request = (scope.clone(), name.clone(), uid).to_wire();
        self.operation(request, |mut rpc, r| async move {
            rpc.volume_destroy_key(r).await
        })
        .await
    }

    /// `Node.RenewalToken`, as [`crate::Seam::renewal_token`]: whether it replaced one.
    pub async fn renewal_token(
        &self,
        node: &Name,
        record: RenewalTokenRecord,
    ) -> Result<bool, OpError> {
        let request = (node.clone(), record).to_wire();
        self.operation(request, |mut rpc, r| async move {
            rpc.node_renewal_token(r).await
        })
        .await
    }

    /// `Node.Remove`, as [`crate::Seam::remove_node`].
    pub async fn remove_node(&self, node: &Name) -> Result<(), OpError> {
        let request = v1::NodeRequest {
            node: node.as_str().to_owned(),
        };
        self.operation(
            request,
            |mut rpc, r| async move { rpc.node_remove(r).await },
        )
        .await
    }
}

impl Operations for Client {
    fn renew_certificate(
        &self,
        node: Name,
        caller: Uuid,
        csr_der: Vec<u8>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(
            self.operation((node, caller, csr_der).to_wire(), |mut rpc, r| async move {
                rpc.node_renew_certificate(r).await
            }),
        )
    }

    fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> OpFuture<'_, FirstCertificates> {
        let request = (node, cert_der, peer_csr_der, controller_csr_der).to_wire();
        Box::pin(self.operation(request, |mut rpc, r| async move {
            rpc.member_first_certificates(r).await
        }))
    }

    fn join_file_key(&self, join: FileKeyJoin) -> OpFuture<'_, Certificate> {
        Box::pin(self.operation(join.to_wire(), |mut rpc, r| async move {
            rpc.join_file_key(r).await
        }))
    }

    fn join_begin(&self, join: TpmJoin) -> OpFuture<'_, Challenge> {
        Box::pin(self.operation(join.to_wire(), |mut rpc, r| async move {
            rpc.join_begin(r).await
        }))
    }

    fn join_finish(&self, answer: TpmAnswer) -> OpFuture<'_, Certificate> {
        Box::pin(self.operation(answer.to_wire(), |mut rpc, r| async move {
            rpc.join_finish(r).await
        }))
    }

    fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(
            self.operation((node, csr_der, peer).to_wire(), |mut rpc, r| async move {
                rpc.join_resume(r).await
            }),
        )
    }

    fn join_renew_with_token(
        &self,
        token: Secret,
        csr_der: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(
            self.operation((token, csr_der, peer).to_wire(), |mut rpc, r| async move {
                rpc.join_renew_with_token(r).await
            }),
        )
    }

    fn server_certificate(&self, role: ServerRole, csr_der: Vec<u8>) -> OpFuture<'_, Certificate> {
        Box::pin(
            self.operation((role, csr_der).to_wire(), |mut rpc, r| async move {
                rpc.server_certificate(r).await
            }),
        )
    }
}

impl PlatformKeyOperations for Client {
    fn volume_key(
        &self,
        node: Name,
        caller: Uuid,
        scope: Scope,
        name: Name,
        uid: Uuid,
    ) -> KeyFuture<'_> {
        Box::pin(async move {
            let request = (node, caller, (scope, name, uid)).to_wire();
            let place = match self.call_place().await {
                Ok(p) => p,
                // Nothing sent.
                Err(e) => {
                    return VolumeKeyAnswer {
                        writes: 0,
                        key: Err(OpError::Store(e)),
                    };
                }
            };
            let mut rpc = self.ops();
            let answer = self
                .to_its_end(place, async move { rpc.volume_key(request).await })
                .await;
            answer
                .ok()
                .and_then(|m| VolumeKeyAnswer::from_wire(m).ok())
                .unwrap_or_else(|| VolumeKeyAnswer {
                    writes: 2,
                    key: Err(lost()),
                })
        })
    }
}

impl BackupOperations for Client {
    fn make_backup(&self) -> BackupFuture<'_> {
        Box::pin(async move {
            let _reading = place(&self.0.readings).await.map_err(OpError::Store)?;
            let mut parts = self
                .ops()
                .backup_make(v1::BackupRequest {})
                .await
                .map_err(|s| OpError::Store(self.lost(&s)))?
                .into_inner();
            let next = |p: Result<Option<v1::BackupPart>, Status>| match p {
                Ok(p) => Ok(p),
                Err(s) => Err(OpError::Store(self.lost(&s))),
            };
            let Some(first) = next(parts.message().await)? else {
                return Err(lost());
            };
            let mut assembly = match backup_first(first).map_err(|_| lost())? {
                BackupFirst::Done(made) => return made,
                BackupFirst::Follows(a) => a,
            };
            while let Some(part) = next(parts.message().await)? {
                assembly.push(part).map_err(|_| lost())?;
            }
            assembly.finish().map(Some).map_err(|_| lost())
        })
    }
}
