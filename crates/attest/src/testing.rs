//! Test helpers (feature `test-util`, and this crate's own tests): TPM structures marshalled as a
//! TPM marshals them, and a software attestation key that signs them. Nothing here belongs in
//! production code: a key outside a TPM proves nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer as _;

use crate::wire::{
    TPM_ALG_ECC, TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_ECC_NIST_P256,
    TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY, TPM_ST_ATTEST_QUOTE, attr,
};

/// Marshals a P-256 `TPMT_PUBLIC` (test helper, mirrors what a TPM produces).
pub fn ecc_public(attributes: u32, ecdsa: bool, x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    v.extend_from_slice(&attributes.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    if ecdsa {
        v.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    } else {
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    }
    v.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(x);
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(y);
    v
}

pub fn certify_attest(extra: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    v.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&(extra.len() as u16).to_be_bytes());
    v.extend_from_slice(extra);
    v.extend_from_slice(&[0u8; 8 + 4 + 4 + 1 + 8]);
    v.extend_from_slice(&(name.len() as u16).to_be_bytes());
    v.extend_from_slice(name);
    v.extend_from_slice(&0u16.to_be_bytes());
    v
}

/// A `TPMS_ATTEST` of type quote over `selections` (hash, bitmap), as a TPM marshals it.
pub fn quote_attest(extra: &[u8], selections: &[(u16, &[u8])], digest: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    v.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&(extra.len() as u16).to_be_bytes());
    v.extend_from_slice(extra);
    // TPMS_CLOCK_INFO: clock 0, resetCount 3, restartCount 5, safe; then firmwareVersion 0.
    v.extend_from_slice(&0u64.to_be_bytes());
    v.extend_from_slice(&3u32.to_be_bytes());
    v.extend_from_slice(&5u32.to_be_bytes());
    v.extend_from_slice(&[1]);
    v.extend_from_slice(&0u64.to_be_bytes());
    v.extend_from_slice(&(selections.len() as u32).to_be_bytes());
    for (hash, bits) in selections {
        v.extend_from_slice(&hash.to_be_bytes());
        v.extend_from_slice(&[bits.len() as u8]);
        v.extend_from_slice(bits);
    }
    v.extend_from_slice(&(digest.len() as u16).to_be_bytes());
    v.extend_from_slice(digest);
    v
}

pub fn ecdsa_signature(sig: &p256::ecdsa::Signature) -> Vec<u8> {
    let (r, s) = sig.split_bytes();
    let mut v = Vec::new();
    v.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(&r);
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(&s);
    v
}

/// The `pcrSelect` of PCR 7 and PCR 11, as a TPM with 24 PCRs sends it.
pub const SELECT_7_11: &[u8] = &[0x80, 0x08, 0x00];

/// A software attestation key: what [`crate::begin`] takes as an AK (restricted, signing, fixed
/// to its TPM), signing outside any TPM.
#[derive(Debug)]
pub struct SoftAk {
    key: SigningKey,
    public: Vec<u8>,
}

impl Default for SoftAk {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftAk {
    pub fn new() -> Self {
        use p256::elliptic_curve::Generate;
        let key =
            SigningKey::generate_from_rng(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng));
        let p = key.verifying_key().to_sec1_point(false);
        let public = ecc_public(
            attr::RESTRICTED
                | attr::SIGN
                | attr::FIXED_TPM
                | attr::FIXED_PARENT
                | attr::SENSITIVE_DATA_ORIGIN
                | attr::USER_WITH_AUTH,
            true,
            p.x().unwrap().as_slice().try_into().unwrap(),
            p.y().unwrap().as_slice().try_into().unwrap(),
        );
        Self { key, public }
    }

    /// Its marshalled `TPMT_PUBLIC`.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// `TPMT_SIGNATURE` over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = self.key.sign(msg);
        ecdsa_signature(&sig)
    }

    /// A quote (`TPMS_ATTEST`, `TPMT_SIGNATURE`) over `nonce` of PCR 7 and PCR 11 holding `pcr7`
    /// and `pcr11`.
    pub fn quote(&self, nonce: &[u8], pcr7: &[u8; 32], pcr11: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use sha2::Digest as _;
        let digest = sha2::Sha256::new()
            .chain_update(pcr7)
            .chain_update(pcr11)
            .finalize();
        let quote = quote_attest(nonce, &[(TPM_ALG_SHA256, SELECT_7_11)], &digest);
        let sig = self.sign(&quote);
        (quote, sig)
    }
}

/// The boot event log of a sealed development node (OVMF, Secure Boot on), from
/// `torngat-boottrust`'s fixtures.
pub const BOOT_LOG: &[u8] = include_bytes!("../../boottrust/tests/fixtures/eventlog-sealed.bin");

/// The boot policy that accepts exactly the Secure Boot certificates `log` shows.
pub fn policy_of(log: &[u8]) -> torngat_pki::BootPolicy {
    let s = crate::boot::signers_of(log).unwrap();
    torngat_pki::BootPolicy {
        version: torngat_pki::BOOT_POLICY_VERSION,
        required: true,
        pk: s.pk,
        kek: s.kek,
        db: s.db,
        boot: s.boot,
    }
}

/// What a node would send to prove its boot, made with a [`SoftAk`].
#[derive(Debug, Clone)]
pub struct SoftProof {
    pub quote: Vec<u8>,
    pub signature: Vec<u8>,
    pub pcr7: [u8; 32],
    pub pcr11: [u8; 32],
}

impl SoftAk {
    /// A proof of the boot `log` records over `nonce`: the quote of PCR 7 as `log` replays it and
    /// of a PCR 11 of `0xbb` bytes.
    pub fn prove(&self, nonce: &[u8], log: &[u8]) -> SoftProof {
        let pcr7 = torngat_boottrust::eventlog::parse(log)
            .map(|l| l.replay(7))
            .unwrap_or_default();
        let pcr11 = [0xbb; 32];
        let (quote, signature) = self.quote(nonce, &pcr7, &pcr11);
        SoftProof {
            quote,
            signature,
            pcr7,
            pcr11,
        }
    }
}

/// A credential for the object named `name` under the trusted EK `ek`, made with the controller's
/// own [`crate::credential::make_credential`] but without [`crate::begin`]'s checks of the key: for
/// a test that shows what a TPM does with a key `begin` would refuse. The secret, and the
/// challenge as a node gets it.
pub fn credential_for(ek: &crate::Endorsement, name: &[u8]) -> ([u8; 32], crate::Challenge) {
    let secret = torngat_pki::random::<32>().unwrap();
    let blob = crate::credential::make_credential(&ek.key, name, &secret).unwrap();
    (
        secret,
        crate::Challenge {
            id_object: blob.id_object,
            encrypted_secret: blob.encrypted_secret,
            nonce: [0; 32],
        },
    )
}
