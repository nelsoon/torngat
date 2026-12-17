//! The join's operations (#144 S2-3a-2, owner's decisions Q371 a, Q372 a): the arguments and
//! the answers of `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume` and
//! `Join.RenewWithToken`, the five RPCs of the join endpoint ([`Operations`]). The join endpoint
//! (the serving program) ends the node's TLS and checks the version and the name; the controller
//! program checks everything else on its own reads, signs and writes.
//!
//! The secrets a joining node sends (a join token's secret, a renewal token, the secret its TPM
//! activated) cross in a [`Secret`]: erased when the operation drops it, never shown. The
//! caller's address is the serving program's word, for the operation's log lines only: it
//! decides nothing.
//!
//! [`Operations`]: super::Operations

use std::net::SocketAddr;

use torngat_api::Name;
use zeroize::Zeroizing;

/// Bytes a joining node sent that are secret: erased when dropped; its `Debug` shows nothing of
/// them.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The secret's bytes, to check them.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// A secret sent as text (a renewal token): its bytes, not copied.
impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `Join.FileKey`'s arguments: a join with a key in a file (`Join`).
pub struct FileKeyJoin {
    pub node: Name,
    pub token_id: String,
    pub token_secret: Secret,
    /// The node's CSR (DER).
    pub csr_der: Vec<u8>,
    /// The caller's address, as the serving program says it: for the log only.
    pub peer: Option<SocketAddr>,
}

impl std::fmt::Debug for FileKeyJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyJoin")
            .field("node", &self.node)
            .field("token_id", &self.token_id)
            .field("token_secret", &self.token_secret)
            .field("csr_der", &self.csr_der.len())
            .field("peer", &self.peer)
            .finish()
    }
}

/// `Join.Begin`'s arguments: the first step of a join with a key in a TPM (`BeginTpmJoin`).
pub struct TpmJoin {
    pub node: Name,
    pub token_id: String,
    pub token_secret: Secret,
    /// The node's CSR (DER), signed by its TPM-held key.
    pub csr_der: Vec<u8>,
    /// The TPM's endorsement key certificate (DER).
    pub ek_cert_der: Vec<u8>,
    /// The attestation key's and the node key's public parts, as the TPM marshals them.
    pub ak_public: Vec<u8>,
    pub node_key_public: Vec<u8>,
    /// What the node says of its root file system, the number as it was sent: the operation
    /// decodes it, after the token's check.
    pub root_disk: i32,
}

impl std::fmt::Debug for TpmJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmJoin")
            .field("node", &self.node)
            .field("token_id", &self.token_id)
            .field("token_secret", &self.token_secret)
            .field("csr_der", &self.csr_der.len())
            .field("ek_cert_der", &self.ek_cert_der.len())
            .field("ak_public", &self.ak_public.len())
            .field("node_key_public", &self.node_key_public.len())
            .field("root_disk", &self.root_disk)
            .finish()
    }
}

/// What `Join.Begin` answers: the challenge the node's TPM answers. The credential's two parts
/// are not shown.
pub struct Challenge {
    pub challenge_id: String,
    pub id_object: Vec<u8>,
    pub encrypted_secret: Vec<u8>,
    pub nonce: Vec<u8>,
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenge")
            .field("challenge_id", &self.challenge_id)
            .field("id_object", &"<redacted>")
            .field("encrypted_secret", &"<redacted>")
            .field("nonce", &self.nonce)
            .finish()
    }
}

/// `Join.Finish`'s arguments: the TPM's answer to a challenge (`FinishTpmJoin`).
pub struct TpmAnswer {
    pub challenge_id: String,
    pub activated_secret: Secret,
    /// What the TPM's certification of the node key gave, and its signature.
    pub certify_attest: Vec<u8>,
    pub certify_signature: Vec<u8>,
    /// The node's proof of its boot, if it sent one.
    pub boot: Option<BootQuote>,
    /// The caller's address, as the serving program says it: for the log only.
    pub peer: Option<SocketAddr>,
}

impl std::fmt::Debug for TpmAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmAnswer")
            .field("challenge_id", &self.challenge_id)
            .field("activated_secret", &self.activated_secret)
            .field("certify_attest", &self.certify_attest.len())
            .field("certify_signature", &self.certify_signature.len())
            .field("boot", &self.boot)
            .field("peer", &self.peer)
            .finish()
    }
}

/// A node's proof of its boot at its join: the quote by the join's attestation key, its
/// signature, the two PCR values and the boot event log (up to 1 MiB).
pub struct BootQuote {
    pub quote: Vec<u8>,
    pub signature: Vec<u8>,
    pub pcr7: Vec<u8>,
    pub pcr11: Vec<u8>,
    pub event_log: Vec<u8>,
}

/// Their lengths only.
impl std::fmt::Debug for BootQuote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootQuote")
            .field("quote", &self.quote.len())
            .field("signature", &self.signature.len())
            .field("pcr7", &self.pcr7.len())
            .field("pcr11", &self.pcr11.len())
            .field("event_log", &self.event_log.len())
            .finish()
    }
}

/// Without the operations: the join's refusal.
pub(crate) const NO_JOIN: &str = "this controller does not enroll nodes";
