//! Boot trust: what the firmware measured into PCR 7, what it will measure after a change to its
//! Secure Boot lists or to the signer of the boot chain, and which LUKS2 TPM slot is sealed to
//! which state. Pure Rust, no I/O: every function reads only the bytes it is given.
//!
//! - [`eventlog`]: the crypto-agile TCG2 event log (the SHA-256 bank) and its replay.
//! - [`efivar`]: `EFI_SIGNATURE_LIST`s (the contents of PK, KEK, db and dbx), time-based
//!   authenticated variable payloads (`.auth`), `UEFI_VARIABLE_DATA`.
//! - [`predict`]: PCR 7 after replacing PK, KEK, db or dbx and the db authority events.
//! - [`policy`]: the policy digest `systemd-cryptenroll` seals a TPM2 token to (a signed PCR 11
//!   policy, then PCR 7 literal and PCRs 12, 13, 15 zero), and which token is for which state.
//! - [`pe`]: the certificates in a PE image's Authenticode signature.
//! - [`trust`]: whether the firmware's db and dbx admit a signer certificate.
//!
//! # What it does not verify
//!
//! - **No signature is verified**: not the PKCS#7 signature of an `.auth` payload, not a PE's
//!   Authenticode signature or image hash, not a certificate chain, not the signed PCR policy.
//!   The firmware checks `.auth` and image signatures, the TPM checks the policy signature, and
//!   `systemd-cryptenroll` and `cryptsetup` do all sealing. This crate only parses and hashes.
//! - **The event log is not authenticated.** [`eventlog::Log::replay`] says what the log claims;
//!   the caller must compare it with the TPM's PCR value before trusting any prediction made from
//!   that log.
//! - **Prediction assumes the firmware measures as the log shows**: each variable event is the
//!   SHA-256 of its whole `UEFI_VARIABLE_DATA` (checked on the events it replaces), the same
//!   variables in the same order, and one db authority event per distinct db entry used, in the
//!   order first used. Firmware that measures differently is predicted wrongly; only virtual
//!   firmware (OVMF) has been checked.
//! - [`trust::firmware_accepts`] matches a certificate in db only by exact bytes (a CA in db that
//!   issued the signer is not recognised, so the answer is "no"), and does not look at image
//!   hashes in db or dbx, nor at revocation times in dbx (any listed TBS hash counts as revoked).
//! - [`policy`] knows one policy shape (RSA policy key, PCRs 7, 12, 13, 15, SHA-256 bank), as
//!   calibrated against systemd 257 and 259. A token of any other shape is reported as unknown.

#![forbid(unsafe_code)]

mod der;
pub mod efivar;
pub mod eventlog;
pub mod pe;
pub mod policy;
pub mod predict;
mod read;
pub mod trust;

/// GUIDs, in the usual text form; the firmware stores them little-endian
/// ([`uuid::Uuid::to_bytes_le`]).
pub use uuid::Uuid as Guid;

/// Every error names what was being parsed; none carries input bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}: truncated")]
    Truncated(&'static str),
    #[error("{0}: larger than the limit")]
    TooLarge(&'static str),
    #[error("{0}: malformed")]
    Malformed(&'static str),
    #[error("{0}: not supported")]
    Unsupported(&'static str),
    #[error("no {0} event in the log")]
    NoEvent(&'static str),
    #[error("{0}: the logged digest is not the SHA-256 of the event data")]
    DigestForm(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
