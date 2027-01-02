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
use std::sync::Arc;

use tonic::{Response, Status};
use torngat_api::node::MemberKind;
use torngat_api::{Name, Scope};
use torngat_keys::Text;
use torngat_members::Record;
use torngat_members::cleared::Mark;
use torngat_members::level::Stored as LevelStored;
use torngat_pki::{RenewalTokenRecord, ServerRole};
use torngat_proto::seam::v1;
use torngat_store::NodeId;
use uuid::Uuid;

use super::{Client, OpsRpc, StoreError, failure, over_bound, place};
use crate::wire::{BackupFirst, Wire, backup_first};
use crate::{AdminKeys, EndWait};
use crate::{
    BackupFuture, BackupOperations, Certificate, Challenge, FileKeyJoin, FirstCertificates,
    KeyFuture, OpError, OpFuture, Operations, PlatformKeyOperations, Proof, ProviderAt,
    ProviderSecretOperations, Quota, QuotaAsk, Secret, TpmAnswer, TpmJoin, VolumeKeyAnswer,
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

    /// `Uid.New` (the customers' caller's). It writes nothing: it stops when its caller goes away.
    pub async fn new_uid(&self) -> Result<Uuid, StoreError> {
        let _place = self.call_place().await?;
        let answer = self.ops().uid_new(v1::UidNewRequest {}).await;
        let answer = answer.map_err(|s| self.lost(&s))?.into_inner();
        use v1::uid_new_answer::Answer;
        match answer.answer {
            Some(Answer::Uid(u)) => Uuid::from_wire(u).map_err(|_| StoreError::Unavailable),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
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
        if self.loses_answer() {
            return Err(lost());
        }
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

    /// `Project.End`, as [`crate::Seam::end_project`].
    pub async fn end_project(&self, scope: &Scope, uid: Uuid, marked: u64) -> Result<(), OpError> {
        let request = (scope.clone(), uid, marked).to_wire();
        self.operation(
            request,
            |mut rpc, r| async move { rpc.project_end(r).await },
        )
        .await
    }

    /// `Scheduler.State`, as [`crate::Seam::scheduler_state`].
    pub async fn scheduler_state(
        &self,
    ) -> Result<Option<torngat_api::node::SchedulerStatus>, OpError> {
        self.operation(v1::SchedulerStateRequest {}, |mut rpc, r| async move {
            rpc.scheduler_state(r).await
        })
        .await
    }

    /// `Quota.Use`, as [`crate::Seam::quota_use`].
    pub async fn quota_use(&self, scope: &Scope, ask: QuotaAsk) -> Result<Quota, OpError> {
        let request = (scope.clone(), ask).to_wire();
        self.operation(request, |mut rpc, r| async move { rpc.quota_use(r).await })
            .await
    }

    /// `Node.RenewalToken`, as [`crate::Seam::renewal_token`]: whether it replaced one.
    pub async fn renewal_token(
        &self,
        node: &Name,
        record: RenewalTokenRecord,
        proof: Proof,
    ) -> Result<bool, OpError> {
        let request = (node.clone(), record, proof).to_wire();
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

    /// `Members.Create`, as [`crate::Seam::member_create`]: the new record's id.
    pub async fn member_create(
        &self,
        node: &Name,
        kind: MemberKind,
        proof: Proof,
    ) -> Result<NodeId, OpError> {
        let request = (node.clone(), kind, proof).to_wire();
        self.operation(
            request,
            |mut rpc, r| async move { rpc.members_create(r).await },
        )
        .await
    }

    /// `Members.MarkRemoving`, as [`crate::Seam::member_mark_removing`]: the record as written.
    pub async fn member_mark_removing(
        &self,
        id: NodeId,
        kind: MemberKind,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.operation((id, kind, proof).to_wire(), |mut rpc, r| async move {
            rpc.members_mark_removing(r).await
        })
        .await
    }

    /// `Members.Renew`, as [`crate::Seam::member_renew`]: the record's id and the record.
    pub async fn member_renew(
        &self,
        node: &Name,
        proof: Proof,
    ) -> Result<(NodeId, Record), OpError> {
        let request = (node.clone(), proof).to_wire();
        self.operation(
            request,
            |mut rpc, r| async move { rpc.members_renew(r).await },
        )
        .await
    }

    /// `Members.SetAddress`, as [`crate::Seam::member_set_address`]: the record as written.
    pub async fn member_set_address(
        &self,
        id: NodeId,
        address: SocketAddr,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.operation((id, address, proof).to_wire(), |mut rpc, r| async move {
            rpc.members_set_address(r).await
        })
        .await
    }

    /// `Members.MakeController`, as [`crate::Seam::member_make_controller`]: the record as
    /// written.
    pub async fn member_make_controller(
        &self,
        id: NodeId,
        proof: Proof,
    ) -> Result<Record, OpError> {
        self.operation((id, proof).to_wire(), |mut rpc, r| async move {
            rpc.members_make_controller(r).await
        })
        .await
    }

    /// `Members.EndWait`, as [`crate::Seam::member_end_wait`]: the record and the mark as stored.
    pub async fn member_end_wait(
        &self,
        node: &Name,
        id: NodeId,
        ending: EndWait,
        proof: Proof,
    ) -> Result<(Record, Mark), OpError> {
        let request = (node.clone(), id, ending, proof).to_wire();
        self.operation(request, |mut rpc, r| async move {
            rpc.members_end_wait(r).await
        })
        .await
    }

    /// `AdminKeys.Replace`, as [`crate::Seam::replace_admin_keys`].
    pub async fn replace_admin_keys(&self, keys: &AdminKeys, revision: u64) -> Result<(), OpError> {
        let request = (keys.clone(), revision).to_wire();
        self.operation(request, |mut rpc, r| async move {
            rpc.admin_keys_replace(r).await
        })
        .await
    }

    /// `Level.Hold`, as [`crate::Seam::set_level_hold`]: what is stored after.
    pub async fn set_level_hold(&self, hold: bool, proof: Proof) -> Result<LevelStored, OpError> {
        let request = (hold, proof).to_wire();
        self.operation(request, |mut rpc, r| async move { rpc.level_hold(r).await })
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
        epoch: u64,
    ) -> KeyFuture<'_> {
        Box::pin(async move {
            let request = (node, caller, (scope, name, uid), epoch).to_wire();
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

impl ProviderSecretOperations for Client {
    fn seal_provider_secret(
        &self,
        at: ProviderAt,
        secret: Arc<Text>,
        by: String,
        proof: Proof,
    ) -> OpFuture<'_, ()> {
        let request = (at, secret, by, proof).to_wire();
        Box::pin(self.operation(request, |mut rpc, r| async move {
            rpc.provider_seal_secret(r).await
        }))
    }

    fn open_provider_secret(&self, at: ProviderAt) -> OpFuture<'_, Text> {
        let request = v1::ProviderOpenSecretRequest {
            provider: Some(at.to_wire()),
        };
        Box::pin(self.operation(request, |mut rpc, r| async move {
            rpc.provider_open_secret(r).await
        }))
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
                BackupFirst::Done(made) => {
                    // To the answer's end, as `Client::rows`.
                    let _ = parts.message().await;
                    return made;
                }
                BackupFirst::Follows(a) => a,
            };
            while let Some(part) = next(parts.message().await)? {
                assembly.push(part).map_err(|_| lost())?;
            }
            assembly.finish().map(Some).map_err(|_| lost())
        })
    }
}
