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
//! - **Prediction needs trusted inputs**: the [`predict::Changes`] must come from trusted content
//!   (the signed image's manifest), never from the ESP or the running system, and the log's
//!   replay must equal the TPM's real PCR 7 before [`predict::pcr7`] is called.
//! - [`trust::firmware_accepts`] checks only the signer certificate: it matches it in db by exact
//!   bytes (a CA in db that issued the signer is not recognised, so the answer is "no"), and a
//!   dbx entry for an intermediate CA in the signer's chain is not seen. It does not look at
//!   image hashes in db or dbx, nor at revocation times in dbx (any listed TBS hash counts as
//!   revoked). An `Err` from it must be treated as "not accepted".
//! - [`policy::match_slots`] reports what the header's tokens claim. The LUKS2 header is
//!   untrusted: a match is no proof that the keyslot is sealed by the TPM, or that it exists. The
//!   caller checks the keyslot too, and never keeps or removes a slot on a match or a `None`
//!   alone.
//! - [`policy`] knows one policy shape (RSA policy key, PCRs 7, 12, 13, 15, SHA-256 bank), as
//!   calibrated against systemd 257 and 259. A token of any other shape is reported as unknown.
//! - [`pe`] is tested on PE32+ (x86-64) and PE32 (ia32) images signed by `sbsign` only.
//!
//! # Limits
//!
//! Every parser checks each size and count against what is left of its input and against these
//! limits, and returns an error, never a panic or an allocation of an input-declared size:
//!
//! | Input | Limit | Why |
//! |---|---|---|
//! | Event log | [`eventlog::MAX_LOG_SIZE`] 8 MiB | four Secure Boot variables at their limit, and the rest |
//! | Events in a log | [`eventlog::MAX_EVENTS`] 10 000 | logs seen: ~100; grub logs a few thousand |
//! | Event data | [`eventlog::MAX_EVENT_DATA`] 1 MiB + 2080 B | a whole variable with its name |
//! | Digest algorithms; digest size | 16; 64 bytes | the TCG registry has fewer; SHA-512 |
//! | Variable, `.auth` file | [`efivar::MAX_VARIABLE_SIZE`] 1 MiB | variable stores are 64–256 KiB |
//! | Variable name | [`efivar::MAX_NAME_LEN`] 1024 UTF-16 units | Secure Boot names are 2–10 |
//! | LUKS2 JSON | [`policy::MAX_JSON_SIZE`] 4 MiB | the LUKS2 metadata maximum |
//! | RSA modulus; exponent | 512 bytes; 4 bytes | TPM2B_PUBLIC_KEY_RSA; TPMT_PUBLIC |
//! | PE image | [`pe::MAX_IMAGE_SIZE`] 1 GiB | a UKI is ~90 MiB (no copy is made) |
//! | Signatures in a PE; certificates in one | 16; 64 | sbsign writes one, with one certificate |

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
