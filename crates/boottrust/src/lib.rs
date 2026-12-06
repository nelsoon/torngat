//! Boot trust: what the firmware measured into PCR 7, what it will measure after a change to its
//! Secure Boot lists or to the signer of the boot chain, and which LUKS2 TPM slot is sealed to
//! which state. Pure Rust, no I/O: every function reads only the bytes it is given.
//!
//! - [`eventlog`]: the crypto-agile TCG2 event log (the SHA-256 bank) and its replay.
//! - [`efivar`]: `EFI_SIGNATURE_LIST`s (the contents of PK, KEK, db and dbx), time-based
//!   authenticated variable payloads (`.auth`), `UEFI_VARIABLE_DATA`, efivarfs files.
//! - [`predict`]: PCR 7 after replacing PK, KEK, db or dbx and the boot chain's db authorities.
//! - [`policy`]: the policy digest `systemd-cryptenroll` seals a TPM2 token to (a signed PCR 11
//!   policy, then PCR 7 literal and PCRs 12, 13, 15 zero), and which token is for which state.
//! - [`pe`]: the signer certificate of a PE image's Authenticode signature.
//! - [`trust`]: whether the firmware's db and dbx admit a signer certificate.
//! - [`state`]: the Secure Boot state a log's PCR 7 events describe (on or off, PK, KEK, db, and
//!   the db entries that verified images), for a verifier that judges it.
//!
//! # What it does not verify, and what the caller must
//!
//! - **No signature is verified**: not the PKCS#7 signature of an `.auth` payload, not a PE's
//!   Authenticode signature or image hash, not a certificate chain, not the signed PCR policy.
//!   The firmware checks `.auth` and image signatures, the TPM checks the policy signature, and
//!   `systemd-cryptenroll` and `cryptsetup` do all sealing. This crate only parses and hashes.
//! - **The event log is not authenticated.** [`eventlog::Log::replay`] says what the log claims;
//!   [`state::secure_boot_state`] says what its PCR 7 events claim, and is worth something only
//!   once the caller has compared that replay with a PCR 7 value the TPM vouches for (a quote).
//! - **Before enrolling a slot for a prediction**, the caller ensures: the log's replay equals the
//!   TPM's real PCR 7; this boot's root was opened by a TPM slot whose literal PCR 7 equals that
//!   value (never after a recovery-key unlock, which would approve an unapproved starting state);
//!   and the [`predict::Changes`], `BootChain.old` included, come from trusted content (the
//!   running image's verified manifest), never from the ESP or the running system.
//! - **Clean-up:** an old slot is removed only after the new state has unlocked with the new
//!   slot, and nothing is removed at all if any token is [`policy::Token::Malformed`].
//! - **Prediction follows a model** (see [`predict`]): only known PCR 7 events, the firmware
//!   measuring each variable as the SHA-256 of its whole `UEFI_VARIABLE_DATA`, and EDK2's
//!   once-per-entry authority events in the order images are verified. Firmware that measures
//!   differently is refused or predicted wrongly; only virtual firmware (OVMF) has been checked.
//! - **efivarfs files** start with 4 attribute bytes; strip them
//!   ([`efivar::strip_efivarfs_attributes`]) before passing contents to this crate.
//! - [`trust::firmware_accepts`] judges only the signer certificate: a CA in db that issued it is
//!   not recognised (the answer is "no"); a dbx entry for an intermediate CA in its chain, or for
//!   another certificate the signature carries, is not seen. It does not look at image hashes in
//!   db or dbx, nor at revocation times in dbx (any listed TBS hash counts as revoked). An `Err`
//!   from it must be treated as "not accepted". A `true` is no proof the firmware boots the
//!   image: EDK2 also checks every certificate in the signature and the image hash against dbx.
//!   The caller refuses an image whose signature carries more than the signer, or treats the
//!   answer as a necessary check only.
//! - [`pe::signer`] accepts only one PKCS#7 signature with one SignerInfo, as `sbsign` writes it,
//!   and is tested on PE32+ (x86-64) and PE32 (ia32) images signed by `sbsign` only.
//! - [`policy::match_slots`] reports what the header's tokens claim. The LUKS2 header is
//!   untrusted: a match is no proof that the keyslot is sealed by the TPM, or that it exists. The
//!   caller checks the keyslot too, never keeps or removes a slot on a match or a `None` alone,
//!   removes nothing if any token is malformed, and does not make the unlock path depend on it.
//! - [`policy`] knows one policy shape (RSA policy key, PCRs 7, 12, 13, 15, SHA-256 bank). The
//!   vector in CI is from systemd 259; agreement with 257 (the shipped version) rests on an
//!   offline calibration not in CI, and a 257 vector must be added before a caller relies on it.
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
//! | LUKS2 JSON | [`policy::MAX_JSON_SIZE`] 256 KiB | 64 KiB LUKS2 metadata, printed indented |
//! | RSA modulus; exponent | 512 bytes; 4 bytes | TPM2B_PUBLIC_KEY_RSA; TPMT_PUBLIC |
//! | PE image | [`pe::MAX_IMAGE_SIZE`] 1 GiB | a UKI is ~90 MiB (no copy is made) |
//! | Signatures in a PE; certificates in it | 1; [`pe::MAX_CERTIFICATES`] 64 | sbsign writes one signature |

#![forbid(unsafe_code)]

mod der;
pub mod efivar;
pub mod eventlog;
pub mod pe;
pub mod policy;
pub mod predict;
mod read;
pub mod state;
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
    #[error("PCR 7 event type {0:#010x} not supported")]
    UnsupportedEvent(u32),
    #[error("inconsistent input: {0}")]
    Inconsistent(&'static str),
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
