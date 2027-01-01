//! The operations' arguments and answers on the wire (#144 S2-5c): each to and from its message
//! of `seam.proto`'s `Operations` service, by the rules of [`super`]: a message that does not
//! convert is refused, never taken as a default (a scope left unset is never the platform's).
//!
//! A call's arguments are a tuple, in the order of the handle's method; its answer is the
//! method's `Result`. A secret a node sent is taken out of the request message (which erases what
//! is left when dropped) into a [`Secret`], and put back into one by a copy of its bytes that the
//! message erases; a volume's key likewise into a `torngat_keys::Secret`, and a provider's client
//! secret into a `torngat_keys::Text`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::node::SchedulerStatus;
use torngat_api::quota::{QuotaLimit, QuotaLimits, QuotaName};
use torngat_api::{Name, Scope};
use torngat_keys::Text;
use torngat_pki::{RenewalTokenRecord, ServerRole};
use torngat_proto::seam::v1::quota_limit::Limit;
use torngat_proto::seam::{MAX_BACKUP_CHUNK, v1};
use torngat_store::Condition;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{Wire, WireError, refused, required, unknown};
use crate::{
    BootQuote, Certificate, Challenge, FileKeyJoin, FirstCertificates, OpError, Proof, ProviderAt,
    Quota, QuotaAsk, QuotaUse, SealedBackup, Secret, TpmAnswer, TpmJoin, VolumeKeyAnswer,
};

impl Wire for Name {
    type Message = String;
    fn to_wire(self) -> String {
        self.as_str().to_owned()
    }
    fn from_wire(name: String) -> Result<Self, WireError> {
        Name::new(name).map_err(|_| refused("a name that is not one"))
    }
}

impl Wire for () {
    type Message = v1::Unit;
    fn to_wire(self) -> v1::Unit {
        v1::Unit {}
    }
    fn from_wire(_: v1::Unit) -> Result<Self, WireError> {
        Ok(())
    }
}

impl Wire for bool {
    type Message = bool;
    fn to_wire(self) -> bool {
        self
    }
    fn from_wire(b: bool) -> Result<Self, WireError> {
        Ok(b)
    }
}

impl Wire for Scope {
    type Message = v1::Scope;
    fn to_wire(self) -> v1::Scope {
        use v1::scope::Kind;
        let kind = match self {
            Scope::Platform => Kind::Platform(v1::Unit {}),
            Scope::Organization { org } => Kind::Organization(org.to_wire()),
            Scope::Project { org, project } => Kind::Project(v1::OrgProject {
                org: org.to_wire(),
                project: project.to_wire(),
            }),
        };
        v1::Scope { kind: Some(kind) }
    }
    fn from_wire(m: v1::Scope) -> Result<Self, WireError> {
        use v1::scope::Kind;
        Ok(match m.kind.ok_or_else(|| unknown("a scope"))? {
            Kind::Platform(_) => Scope::Platform,
            Kind::Organization(org) => Scope::Organization {
                org: Name::from_wire(org)?,
            },
            Kind::Project(p) => Scope::Project {
                org: Name::from_wire(p.org)?,
                project: Name::from_wire(p.project)?,
            },
        })
    }
}

/// A volume: its scope (which must be set), its name and its uid.
impl Wire for (Scope, Name, Uuid) {
    type Message = v1::VolumeRequest;
    fn to_wire(self) -> v1::VolumeRequest {
        v1::VolumeRequest {
            scope: Some(self.0.to_wire()),
            name: self.1.to_wire(),
            uid: self.2.to_wire(),
        }
    }
    fn from_wire(m: v1::VolumeRequest) -> Result<Self, WireError> {
        Ok((
            required(m.scope, "a volume's scope")?,
            Name::from_wire(m.name)?,
            Uuid::from_wire(m.uid)?,
        ))
    }
}

/// `Project.End`: the project's scope (which must be set), its uid, its mark's revision.
impl Wire for (Scope, Uuid, u64) {
    type Message = v1::ProjectEndRequest;
    fn to_wire(self) -> v1::ProjectEndRequest {
        v1::ProjectEndRequest {
            scope: Some(self.0.to_wire()),
            uid: self.1.to_wire(),
            marked: self.2,
        }
    }
    fn from_wire(m: v1::ProjectEndRequest) -> Result<Self, WireError> {
        Ok((
            required(m.scope, "a project's scope")?,
            Uuid::from_wire(m.uid)?,
            m.marked,
        ))
    }
}

/// `Node.Remove`'s node.
pub fn node_from_wire(m: v1::NodeRequest) -> Result<Name, WireError> {
    Name::from_wire(m.node)
}

/// What a request was decided from.
impl Wire for Proof {
    type Message = v1::Proof;
    fn to_wire(self) -> v1::Proof {
        let conditions = self.conditions().iter().cloned();
        v1::Proof {
            conditions: conditions.map(Wire::to_wire).collect(),
        }
    }
    fn from_wire(m: v1::Proof) -> Result<Self, WireError> {
        let conditions = m.conditions.into_iter().map(Condition::from_wire);
        Ok(Proof::new(conditions.collect::<Result<_, _>>()?))
    }
}

/// `Level.Hold`: the hold, and what the request was decided from (which must be set).
impl Wire for (bool, Proof) {
    type Message = v1::LevelHoldRequest;
    fn to_wire(self) -> v1::LevelHoldRequest {
        v1::LevelHoldRequest {
            hold: self.0,
            proof: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::LevelHoldRequest) -> Result<Self, WireError> {
        Ok((m.hold, required(m.proof, "a proof")?))
    }
}

/// `Node.RenewalToken`: the node, the token's record (never its secret), and what the request was
/// decided from (which must be set).
impl Wire for (Name, RenewalTokenRecord, Proof) {
    type Message = v1::RenewalTokenRequest;
    fn to_wire(self) -> v1::RenewalTokenRequest {
        let (node, r, proof) = self;
        v1::RenewalTokenRequest {
            node: node.to_wire(),
            secret_sha256: r.secret_sha256,
            create_time: Some(r.create_time.to_wire()),
            expire_time: Some(r.expire_time.to_wire()),
            proof: Some(proof.to_wire()),
        }
    }
    fn from_wire(m: v1::RenewalTokenRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            RenewalTokenRecord {
                secret_sha256: m.secret_sha256,
                create_time: required::<OffsetDateTime>(m.create_time, "a token's time")?,
                expire_time: required::<OffsetDateTime>(m.expire_time, "a token's expiry")?,
            },
            required(m.proof, "a proof")?,
        ))
    }
}

impl Wire for Certificate {
    type Message = v1::Certificate;
    fn to_wire(self) -> v1::Certificate {
        v1::Certificate {
            chain_pem: self.chain_pem,
            not_after: Some(self.not_after.to_wire()),
        }
    }
    fn from_wire(m: v1::Certificate) -> Result<Self, WireError> {
        Ok(Certificate {
            chain_pem: m.chain_pem,
            not_after: required(m.not_after, "a certificate's expiry")?,
        })
    }
}

impl Wire for FirstCertificates {
    type Message = v1::FirstCertificates;
    fn to_wire(self) -> v1::FirstCertificates {
        v1::FirstCertificates {
            member: self.member,
            peer: Some(self.peer.to_wire()),
            controller: self.controller.map(Wire::to_wire),
        }
    }
    fn from_wire(m: v1::FirstCertificates) -> Result<Self, WireError> {
        Ok(FirstCertificates {
            member: m.member,
            peer: required(m.peer, "a peer certificate")?,
            controller: m.controller.map(Certificate::from_wire).transpose()?,
        })
    }
}

/// `Node.RenewCertificate`: the node, the enrollment's id, the CSR.
impl Wire for (Name, Uuid, Vec<u8>) {
    type Message = v1::RenewCertificateRequest;
    fn to_wire(self) -> v1::RenewCertificateRequest {
        v1::RenewCertificateRequest {
            node: self.0.to_wire(),
            caller: self.1.to_wire(),
            csr_der: self.2,
        }
    }
    fn from_wire(m: v1::RenewCertificateRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            Uuid::from_wire(m.caller)?,
            m.csr_der,
        ))
    }
}

/// `Member.FirstCertificates`: the node, its certificate, its peer CSR and its controller CSR
/// (empty: not asked for).
impl Wire for (Name, Vec<u8>, Vec<u8>, Vec<u8>) {
    type Message = v1::FirstCertificatesRequest;
    fn to_wire(self) -> v1::FirstCertificatesRequest {
        v1::FirstCertificatesRequest {
            node: self.0.to_wire(),
            cert_der: self.1,
            peer_csr_der: self.2,
            controller_csr_der: self.3,
        }
    }
    fn from_wire(m: v1::FirstCertificatesRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            m.cert_der,
            m.peer_csr_der,
            m.controller_csr_der,
        ))
    }
}

/// The caller's address as the serving program says it (for the log only), or refused.
fn peer_from_wire(peer: Option<String>) -> Result<Option<SocketAddr>, WireError> {
    peer.map(|p| {
        p.parse()
            .map_err(|_| refused("a peer that is not an address"))
    })
    .transpose()
}

fn peer_to_wire(peer: Option<SocketAddr>) -> Option<String> {
    peer.map(|p| p.to_string())
}

/// A secret a node sent, taken out of its message (which erases what is left when dropped).
fn take_secret(bytes: &mut Vec<u8>) -> Secret {
    Secret::new(std::mem::take(bytes))
}

impl Wire for FileKeyJoin {
    type Message = v1::FileKeyJoinRequest;
    fn to_wire(self) -> v1::FileKeyJoinRequest {
        v1::FileKeyJoinRequest {
            node: self.node.to_wire(),
            token_id: self.token_id,
            token_secret: self.token_secret.expose().to_vec(),
            csr_der: self.csr_der,
            peer: peer_to_wire(self.peer),
        }
    }
    fn from_wire(mut m: v1::FileKeyJoinRequest) -> Result<Self, WireError> {
        Ok(FileKeyJoin {
            node: Name::from_wire(std::mem::take(&mut m.node))?,
            token_id: std::mem::take(&mut m.token_id),
            token_secret: take_secret(&mut m.token_secret),
            csr_der: std::mem::take(&mut m.csr_der),
            peer: peer_from_wire(m.peer.take())?,
        })
    }
}

impl Wire for TpmJoin {
    type Message = v1::TpmJoinRequest;
    fn to_wire(self) -> v1::TpmJoinRequest {
        v1::TpmJoinRequest {
            node: self.node.to_wire(),
            token_id: self.token_id,
            token_secret: self.token_secret.expose().to_vec(),
            csr_der: self.csr_der,
            ek_cert_der: self.ek_cert_der,
            ak_public: self.ak_public,
            node_key_public: self.node_key_public,
            root_disk: self.root_disk,
        }
    }
    fn from_wire(mut m: v1::TpmJoinRequest) -> Result<Self, WireError> {
        Ok(TpmJoin {
            node: Name::from_wire(std::mem::take(&mut m.node))?,
            token_id: std::mem::take(&mut m.token_id),
            token_secret: take_secret(&mut m.token_secret),
            csr_der: std::mem::take(&mut m.csr_der),
            ek_cert_der: std::mem::take(&mut m.ek_cert_der),
            ak_public: std::mem::take(&mut m.ak_public),
            node_key_public: std::mem::take(&mut m.node_key_public),
            root_disk: m.root_disk,
        })
    }
}

impl Wire for BootQuote {
    type Message = v1::BootQuote;
    fn to_wire(self) -> v1::BootQuote {
        v1::BootQuote {
            quote: self.quote,
            signature: self.signature,
            pcr7: self.pcr7,
            pcr11: self.pcr11,
            event_log: self.event_log,
        }
    }
    fn from_wire(m: v1::BootQuote) -> Result<Self, WireError> {
        Ok(BootQuote {
            quote: m.quote,
            signature: m.signature,
            pcr7: m.pcr7,
            pcr11: m.pcr11,
            event_log: m.event_log,
        })
    }
}

impl Wire for TpmAnswer {
    type Message = v1::TpmAnswerRequest;
    fn to_wire(self) -> v1::TpmAnswerRequest {
        v1::TpmAnswerRequest {
            challenge_id: self.challenge_id,
            activated_secret: self.activated_secret.expose().to_vec(),
            certify_attest: self.certify_attest,
            certify_signature: self.certify_signature,
            boot: self.boot.map(Wire::to_wire),
            peer: peer_to_wire(self.peer),
        }
    }
    fn from_wire(mut m: v1::TpmAnswerRequest) -> Result<Self, WireError> {
        Ok(TpmAnswer {
            challenge_id: std::mem::take(&mut m.challenge_id),
            activated_secret: take_secret(&mut m.activated_secret),
            certify_attest: std::mem::take(&mut m.certify_attest),
            certify_signature: std::mem::take(&mut m.certify_signature),
            boot: m.boot.take().map(BootQuote::from_wire).transpose()?,
            peer: peer_from_wire(m.peer.take())?,
        })
    }
}

impl Wire for Challenge {
    type Message = v1::Challenge;
    fn to_wire(self) -> v1::Challenge {
        v1::Challenge {
            challenge_id: self.challenge_id,
            id_object: self.id_object,
            encrypted_secret: self.encrypted_secret,
            nonce: self.nonce,
        }
    }
    fn from_wire(m: v1::Challenge) -> Result<Self, WireError> {
        Ok(Challenge {
            challenge_id: m.challenge_id,
            id_object: m.id_object,
            encrypted_secret: m.encrypted_secret,
            nonce: m.nonce,
        })
    }
}

/// `Join.Resume`: the node, its CSR, the caller's address.
impl Wire for (Name, Vec<u8>, Option<SocketAddr>) {
    type Message = v1::JoinResumeRequest;
    fn to_wire(self) -> v1::JoinResumeRequest {
        v1::JoinResumeRequest {
            node: self.0.to_wire(),
            csr_der: self.1,
            peer: peer_to_wire(self.2),
        }
    }
    fn from_wire(m: v1::JoinResumeRequest) -> Result<Self, WireError> {
        Ok((Name::from_wire(m.node)?, m.csr_der, peer_from_wire(m.peer)?))
    }
}

/// `Join.RenewWithToken`: the renewal token as the node sent it, its CSR, the caller's address.
impl Wire for (Secret, Vec<u8>, Option<SocketAddr>) {
    type Message = v1::RenewWithTokenRequest;
    fn to_wire(self) -> v1::RenewWithTokenRequest {
        v1::RenewWithTokenRequest {
            token: self.0.expose().to_vec(),
            csr_der: self.1,
            peer: peer_to_wire(self.2),
        }
    }
    fn from_wire(mut m: v1::RenewWithTokenRequest) -> Result<Self, WireError> {
        Ok((
            take_secret(&mut m.token),
            std::mem::take(&mut m.csr_der),
            peer_from_wire(m.peer.take())?,
        ))
    }
}

/// `Server.Certificate`: the role (one this version knows) and the CSR.
impl Wire for (ServerRole, Vec<u8>) {
    type Message = v1::ServerCertificateRequest;
    fn to_wire(self) -> v1::ServerCertificateRequest {
        v1::ServerCertificateRequest {
            role: self.0.to_wire(),
            csr_der: self.1,
        }
    }
    fn from_wire(m: v1::ServerCertificateRequest) -> Result<Self, WireError> {
        Ok((ServerRole::from_wire(m.role)?, m.csr_der))
    }
}

/// `Volume.Key`: the node, the enrollment's id, the volume (which must be set), and the epoch of the
/// grant that the node read.
impl Wire for (Name, Uuid, (Scope, Name, Uuid), u64) {
    type Message = v1::VolumeKeyRequest;
    fn to_wire(self) -> v1::VolumeKeyRequest {
        v1::VolumeKeyRequest {
            node: self.0.to_wire(),
            caller: self.1.to_wire(),
            volume: Some(self.2.to_wire()),
            epoch: self.3,
        }
    }
    fn from_wire(m: v1::VolumeKeyRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            Uuid::from_wire(m.caller)?,
            required(m.volume, "a volume")?,
            m.epoch,
        ))
    }
}

/// An operation's answer: what it gives, or its error.
macro_rules! answer {
    ($t:ty => $m:ident, $a:ident, $ok:ident) => {
        impl Wire for Result<$t, OpError> {
            type Message = v1::$m;
            fn to_wire(self) -> v1::$m {
                use v1::$a::Answer;
                v1::$m {
                    answer: Some(match self {
                        Ok(t) => Answer::$ok(t.to_wire()),
                        Err(e) => Answer::Failed(e.to_wire()),
                    }),
                }
            }
            fn from_wire(m: v1::$m) -> Result<Self, WireError> {
                use v1::$a::Answer;
                Ok(
                    match m.answer.ok_or_else(|| unknown("an operation's answer"))? {
                        Answer::$ok(t) => Ok(<$t>::from_wire(t)?),
                        Answer::Failed(e) => Err(OpError::from_wire(e)?),
                    },
                )
            }
        }
    };
}

pub(super) use answer;

answer!(() => OpAnswer, op_answer, Done);
answer!(bool => RenewalTokenAnswer, renewal_token_answer, Replaced);
answer!(Certificate => CertificateAnswer, certificate_answer, Certificate);
answer!(FirstCertificates => FirstCertificatesAnswer, first_certificates_answer, Certificates);
answer!(Challenge => ChallengeAnswer, challenge_answer, Challenge);
answer!(Option<SchedulerStatus> => SchedulerStateAnswer, scheduler_state_answer, State);
answer!(Quota => QuotaUseAnswer, quota_use_answer, Use);

/// Whose use is asked, and how.
impl Wire for (Scope, QuotaAsk) {
    type Message = v1::QuotaUseRequest;
    fn to_wire(self) -> v1::QuotaUseRequest {
        v1::QuotaUseRequest {
            scope: Some(self.0.to_wire()),
            ask: self.1.to_wire(),
        }
    }
    fn from_wire(m: v1::QuotaUseRequest) -> Result<Self, WireError> {
        Ok((required(m.scope, "a scope")?, Wire::from_wire(m.ask)?))
    }
}

impl Wire for Quota {
    type Message = v1::QuotaUse;
    fn to_wire(self) -> v1::QuotaUse {
        let QuotaUse {
            instances,
            vcpus,
            memory_mib,
            volumes,
            storage_gib,
            images,
            networks,
            projects,
            unreadable,
        } = self.used;
        v1::QuotaUse {
            instances,
            vcpus,
            memory_mib,
            volumes,
            storage_gib,
            images,
            networks,
            projects,
            unreadable,
            limits: self.limits.to_wire(),
            in_force: self.in_force.to_wire(),
        }
    }
    fn from_wire(m: v1::QuotaUse) -> Result<Self, WireError> {
        let used = QuotaUse {
            instances: m.instances,
            vcpus: m.vcpus,
            memory_mib: m.memory_mib,
            volumes: m.volumes,
            storage_gib: m.storage_gib,
            images: m.images,
            networks: m.networks,
            projects: m.projects,
            unreadable: m.unreadable,
        };
        Ok(Quota {
            used,
            limits: Wire::from_wire(m.limits)?,
            in_force: Wire::from_wire(m.in_force)?,
        })
    }
}

/// Those that there are, each once.
impl Wire for QuotaLimits {
    type Message = Vec<v1::QuotaLimit>;
    fn to_wire(self) -> Vec<v1::QuotaLimit> {
        let one = |name: QuotaName| {
            let limit = match self.get(name)? {
                QuotaLimit::At(most) => Limit::At(most),
                QuotaLimit::Unlimited(_) => Limit::Unlimited(v1::Unit {}),
            };
            Some(v1::QuotaLimit {
                name: name.as_str().into(),
                limit: Some(limit),
            })
        };
        QuotaName::ALL.into_iter().filter_map(one).collect()
    }
    fn from_wire(m: Vec<v1::QuotaLimit>) -> Result<Self, WireError> {
        let mut limits = BTreeMap::new();
        for v1::QuotaLimit { name, limit } in m {
            let name = QuotaName::ALL.into_iter().find(|n| n.as_str() == name);
            let name = name.ok_or_else(|| refused("a limit of a name that is none"))?;
            let limit = match limit {
                Some(Limit::At(most)) => QuotaLimit::At(most),
                Some(Limit::Unlimited(_)) => QuotaLimit::UNLIMITED,
                None => return Err(refused("a limit that says nothing")),
            };
            if limits.insert(name, limit).is_some() {
                return Err(refused("two limits of one name"));
            }
        }
        Ok(QuotaLimits::new(|name| limits.get(&name).copied()))
    }
}

impl Wire for ProviderAt {
    type Message = v1::ProviderAt;
    fn to_wire(self) -> v1::ProviderAt {
        v1::ProviderAt {
            organization: self.organization.to_wire(),
            provider: self.provider.to_wire(),
            revision: self.revision,
        }
    }
    fn from_wire(m: v1::ProviderAt) -> Result<Self, WireError> {
        Ok(ProviderAt {
            organization: Name::from_wire(m.organization)?,
            provider: Name::from_wire(m.provider)?,
            revision: m.revision,
        })
    }
}

/// A provider's client secret, taken out of its message.
fn take_text(bytes: &mut Vec<u8>) -> Result<Text, WireError> {
    let text = String::from_utf8(std::mem::take(bytes)).map_err(|e| {
        e.into_bytes().zeroize();
        refused("a client secret that is not text")
    })?;
    Text::new(Zeroizing::new(text)).map_err(|_| refused("a client secret of a length none has"))
}

/// `Provider.SealSecret`: the provider, its secret, who sets it, and what the request was decided
/// from (which must be set).
impl Wire for (ProviderAt, Arc<Text>, String, Proof) {
    type Message = v1::ProviderSealSecretRequest;
    fn to_wire(self) -> v1::ProviderSealSecretRequest {
        v1::ProviderSealSecretRequest {
            provider: Some(self.0.to_wire()),
            client_secret: self.1.expose().as_bytes().to_vec(),
            by: self.2,
            proof: Some(self.3.to_wire()),
        }
    }
    fn from_wire(mut m: v1::ProviderSealSecretRequest) -> Result<Self, WireError> {
        Ok((
            required(m.provider.take(), "a provider")?,
            Arc::new(take_text(&mut m.client_secret)?),
            std::mem::take(&mut m.by),
            required(m.proof.take(), "a proof")?,
        ))
    }
}

impl Wire for Result<Text, OpError> {
    type Message = v1::ProviderOpenSecretAnswer;
    fn to_wire(self) -> v1::ProviderOpenSecretAnswer {
        use v1::provider_open_secret_answer::Answer;
        v1::ProviderOpenSecretAnswer {
            answer: Some(match self {
                Ok(secret) => Answer::ClientSecret(secret.expose().as_bytes().to_vec()),
                Err(e) => Answer::Failed(e.to_wire()),
            }),
        }
    }
    fn from_wire(mut m: v1::ProviderOpenSecretAnswer) -> Result<Self, WireError> {
        use v1::provider_open_secret_answer::Answer;
        let answer = m.answer.take();
        Ok(match answer.ok_or_else(|| unknown("a secret's answer"))? {
            Answer::ClientSecret(mut bytes) => Ok(take_text(&mut bytes)?),
            Answer::Failed(e) => Err(OpError::from_wire(e)?),
        })
    }
}

/// `Volume.Key`'s answer: the writes it proposed (0, 1 or 2; any other count is refused) and the
/// key (32 bytes), received whole as a `torngat_keys::Secret`, or the refusal.
impl Wire for VolumeKeyAnswer {
    type Message = v1::VolumeKeyAnswer;
    fn to_wire(self) -> v1::VolumeKeyAnswer {
        use v1::volume_key_answer::Answer;
        v1::VolumeKeyAnswer {
            writes: self.writes.into(),
            answer: Some(match self.key {
                Ok(k) => Answer::Key(k.expose().to_vec()),
                Err(e) => Answer::Failed(e.to_wire()),
            }),
        }
    }
    fn from_wire(mut m: v1::VolumeKeyAnswer) -> Result<Self, WireError> {
        use v1::volume_key_answer::Answer;
        let writes = u8::try_from(m.writes)
            .ok()
            .filter(|w| *w <= 2)
            .ok_or_else(|| refused("a count of writes above 2"))?;
        let key = match m.answer.take().ok_or_else(|| unknown("a key's answer"))? {
            Answer::Key(mut bytes) => {
                let mut key = Zeroizing::new([0; torngat_keys::KEY_LEN]);
                let whole = bytes.len() == key.len();
                if whole {
                    key.copy_from_slice(&bytes);
                }
                bytes.zeroize();
                if !whole {
                    return Err(refused("a key that is not 32 bytes"));
                }
                Ok(torngat_keys::Secret::received(key))
            }
            Answer::Failed(e) => Err(OpError::from_wire(e)?),
        };
        Ok(VolumeKeyAnswer { writes, key })
    }
}

/// `Backup.Make`'s answer as the parts of its stream: one part that says there is no backup or
/// why, or its length and then its bytes in chunks of at most [`MAX_BACKUP_CHUNK`], each copied
/// when it is taken, so that the sealed backup is held once and not a second time in parts.
pub fn backup_parts(
    made: Result<Option<SealedBackup>, OpError>,
) -> impl Iterator<Item = v1::BackupPart> + Send {
    use v1::backup_part::Part;
    fn part(p: Part) -> v1::BackupPart {
        v1::BackupPart { part: Some(p) }
    }
    let (first, sealed) = match made {
        Err(e) => (Part::Failed(e.to_wire()), None),
        Ok(None) => (Part::NoRecoveryCode(v1::Unit {}), None),
        Ok(Some(s)) => (Part::Length(s.as_bytes().len() as u64), Some(s)),
    };
    let chunks = sealed.into_iter().flat_map(|sealed| {
        let bytes = sealed.into_bytes();
        let count = bytes.len().div_ceil(MAX_BACKUP_CHUNK);
        (0..count).map(move |i| {
            let end = ((i + 1) * MAX_BACKUP_CHUNK).min(bytes.len());
            part(Part::Chunk(bytes[i * MAX_BACKUP_CHUNK..end].to_vec()))
        })
    });
    std::iter::once(part(first)).chain(chunks)
}

/// What the first part of `Backup.Make`'s stream says. `Debug` shows only its name, as the
/// backup's.
pub enum BackupFirst {
    /// The whole answer: no backup, or why not.
    Done(Result<Option<SealedBackup>, OpError>),
    /// A backup follows, in chunks.
    Follows(BackupAssembly),
}

/// The first part of `Backup.Make`'s stream; a chunk first, or a part left unset, is refused.
pub fn backup_first(m: v1::BackupPart) -> Result<BackupFirst, WireError> {
    use v1::backup_part::Part;
    Ok(match m.part.ok_or_else(|| unknown("a backup's part"))? {
        Part::Length(length) => BackupFirst::Follows(BackupAssembly {
            length: usize::try_from(length).map_err(|_| refused("a backup's length"))?,
            bytes: vec![],
        }),
        Part::NoRecoveryCode(_) => BackupFirst::Done(Ok(None)),
        Part::Failed(e) => BackupFirst::Done(Err(OpError::from_wire(e)?)),
        Part::Chunk(_) => return Err(refused("a backup's chunk before its length")),
    })
}

impl std::fmt::Debug for BackupFirst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupFirst(<redacted>)")
    }
}

/// A backup's chunks, gathered up to the length its first part announced: one byte more, a part
/// that is not a chunk, or fewer bytes at the end, is refused, so that a backup crosses whole or
/// not at all. `Debug` shows only its name, as the backup's.
pub struct BackupAssembly {
    length: usize,
    bytes: Vec<u8>,
}

impl BackupAssembly {
    /// The next part.
    pub fn push(&mut self, m: v1::BackupPart) -> Result<(), WireError> {
        let Some(v1::backup_part::Part::Chunk(chunk)) = m.part else {
            return Err(refused("a backup's part after its length that is no chunk"));
        };
        if chunk.len() > self.length - self.bytes.len() {
            return Err(refused("a backup longer than its length"));
        }
        self.bytes.extend_from_slice(&chunk);
        Ok(())
    }

    /// The backup, once the stream ended.
    pub fn finish(self) -> Result<SealedBackup, WireError> {
        if self.bytes.len() != self.length {
            return Err(refused("a backup shorter than its length"));
        }
        Ok(SealedBackup::new(self.bytes))
    }
}

impl std::fmt::Debug for BackupAssembly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupAssembly(<redacted>)")
    }
}
