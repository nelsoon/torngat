//! The attestation key of the node that `init`, or a `restore` on an empty state directory, sets
//! up as a controller (#441): its controller half's side. A TPM node key comes with an
//! attestation key the node half made in the same TPM, as a join makes it; the controller half
//! checks it as the join's controller does, and its identity records it (`ak_sha256`), so that the
//! node proves its boot with it later (`torngat_controller::boot::prove_boot`, step 8 of the
//! giving of the keys a leader needs when it is given the role `controller` back).
//!
//! - An endorsement certificate can be read from the TPM: the join's own code
//!   (`torngat_attest`). The certificate is checked against the cluster's vendor roots
//!   (`--tpm-ca`, or the backup's); when none signs it, or it is not valid now, it is taken on the
//!   operator's word, as a join token pinned to it would be,
//!   since the operator runs this command on this machine. Then the challenge of a join, which
//!   only the TPM of that endorsement key, holding that attestation key, can activate, and the
//!   attestation key's certification of the node key over its nonce. A failure refuses the command.
//! - The TPM has none: the key is taken on the operator's word, as the node key and the boot
//!   lists are (owner's decision Q328 a), after the checks of its shape the join makes
//!   ([`torngat_attest::check_keys`]). A read that fails refuses in the node half, before any of
//!   this (owner's decisions Q348 b and Q354 a).
//!
//! Nothing here logs; a refusal names the check, never what the node half sent.

use torngat_attest::AttestError;
use torngat_pki::KeyStorage;

use crate::Res;
use crate::offline::Talk;
use crate::offline::wire::{AkChallenge, AkProof, KeyMade};

/// The attestation key to record in the node's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnAk {
    /// SHA-256 (hex) of its `TPMT_PUBLIC`: the identity's `ak_sha256`.
    pub ak_sha256: String,
    pub proof: AkProof,
}

/// One TPM that said two things: refused, never taken on the operator's word.
const NOT_THE_SAME: &str = "the node's TPM did not show the same endorsement certificate for the \
                            node key and for its attestation key: run the command again";

/// Takes the attestation key of the node key `key` from the node half (`talk`), and checks it:
/// with the TPM's endorsement certificate, by the join's challenge, `anchors` the cluster's vendor
/// roots (DER); without, on the operator's word. `None` for a file key. The endorsement key must
/// be the one read for the node key (`key.ek_sha256`, which the identity records), or none of
/// either.
pub(crate) fn take(talk: &mut dyn Talk, key: &KeyMade, anchors: &[Vec<u8>]) -> Res<Option<OwnAk>> {
    if key.storage != KeyStorage::Tpm {
        return Ok(None);
    }
    let made = talk.attestation_key()?;
    let refused = |e: AttestError| format!("the attestation key of this node's TPM: {e}");
    let spki = torngat_pki::ca::csr_spki_sha256(&key.csr)?;
    let Some(cert) = made.ek_cert.as_deref() else {
        if key.ek_sha256.is_some() {
            return Err(NOT_THE_SAME.into());
        }
        let (ak, _) = torngat_attest::check_keys(&made.ak_public, &made.node_key_public, &spki)
            .map_err(refused)?;
        return Ok(Some(OwnAk {
            ak_sha256: torngat_attest::boot::ak_sha256_of(&ak),
            proof: AkProof::OperatorWord,
        }));
    };
    let pin = torngat_attest::ek_pin(cert).map_err(refused)?;
    if !key
        .ek_sha256
        .as_deref()
        .is_some_and(|k| torngat_pki::digest_eq(k, &pin))
    {
        return Err(NOT_THE_SAME.into());
    }
    let (ek, proof) = match torngat_attest::verify_endorsement(cert, anchors, None) {
        Ok(ek) => (ek, AkProof::Vendor),
        // No vendor root signs it, or it is not valid now: the operator's word for it. This call
        // pins the certificate to its own hash, which the call above parsed and found an RSA 2048
        // key in, so it cannot fail here; it only gives the endorsement key `begin` takes.
        Err(AttestError::UntrustedEndorsement) => (
            torngat_attest::verify_endorsement(cert, &[], Some(&pin)).map_err(refused)?,
            AkProof::ThisTpm,
        ),
        Err(e) => return Err(refused(e).into()),
    };
    let (pending, c) = torngat_attest::begin(&ek, &made.ak_public, &made.node_key_public, &spki)
        .map_err(refused)?;
    let answer = talk.challenge(AkChallenge {
        id_object: c.id_object,
        encrypted_secret: c.encrypted_secret,
        nonce: c.nonce.to_vec(),
    })?;
    pending
        .finish(
            &answer.activated_secret,
            &answer.certify_attest,
            &answer.certify_signature,
        )
        .map_err(refused)?;
    Ok(Some(OwnAk {
        ak_sha256: torngat_attest::boot::ak_sha256_of(pending.ak()),
        proof,
    }))
}

#[cfg(test)]
mod tests;
