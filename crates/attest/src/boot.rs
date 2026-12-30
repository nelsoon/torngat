//! Boot attestation: with its TPM as witness, a node shows that it booted with Secure Boot on, through
//! components accepted by this platform's signers only.
//!
//! The node's attestation key (AK, proven at join to live in the node's TPM, see the crate's
//! documentation) signs a `TPM2_Quote` over PCR 7 and PCR 11 of the SHA-256 bank, with the
//! verifier's nonce as qualifying data. With it come the values the node read of both PCRs and
//! its TCG2 boot event log. [`check`] verifies, in this order, each failure with its own
//! [`BootReason`]:
//!
//! 1. the quote: a `TPMS_ATTEST` of type `TPM_ST_ATTEST_QUOTE` with the `TPM_GENERATED_VALUE`
//!    magic that parses exactly, over exactly PCR 7 and PCR 11 of the SHA-256 bank (one
//!    `TPMS_PCR_SELECTION`); its `TPMT_SIGNATURE` (ECDSA, SHA-256) verifies under the AK; its
//!    `extraData` is the nonce. That the nonce was issued once and recently is the caller's
//!    ([`Nonces`], or the join's pending challenge);
//! 2. the log: present, at most [`MAX_LOG_BYTES`], parses within `torngat-boottrust`'s limits, and
//!    its replay of PCR 7, with the PCR 11 value the node states, gives the quote's `pcrDigest`:
//!    SHA-256(PCR 7 || PCR 11), the selected PCRs in ascending order hashed with the signing
//!    scheme's hash (Part 3, `TPM2_Quote`). The TPM signed that digest, so the log's PCR 7 is the
//!    TPM's, and the stated PCR 11 is too: a different PCR 11 would need a second preimage of
//!    SHA-256. When the replay does not give it but the stated PCR 7 does, the log is the wrong
//!    one; when neither does, the stated values are not the quoted ones;
//! 3. the Secure Boot state of the log's PCR 7 events (`torngat_boottrust::state`): Secure Boot
//!    on; every entry of PK, KEK and db an X.509 certificate whose SHA-256 is in the policy's list
//!    for it; at least one image verified, and every db entry measured as having verified an image
//!    a certificate of db whose SHA-256 is in the policy's `boot` list.
//!
//! PCR 11 is recorded, not judged. What this proves and what it does not is in
//! `docs/SECURITY-NOTES.md` (**boot attestation**).

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};
use torngat_api::node::BootReason;
use torngat_boottrust::efivar::{SignatureList, SignatureType};
use torngat_pki::BootPolicy;

use crate::wire::{self, EccPublic, QuoteInfo, TPM_ALG_SHA256};
use crate::{AttestError, ct_eq};

/// Largest boot event log taken in a proof: logs seen are 10 to 60 KiB.
pub const MAX_LOG_BYTES: usize = 1 << 20;
/// Largest quote (`TPMS_ATTEST`) and signature (`TPMT_SIGNATURE`) taken: a TPM's are a few hundred
/// bytes and about 70.
pub const MAX_QUOTE_BYTES: usize = 2048;
pub const MAX_SIGNATURE_BYTES: usize = 512;
/// Largest attestation key description (`TPMT_PUBLIC`) taken: an ECC P-256 one is about 90 bytes.
pub const MAX_AK_PUBLIC_BYTES: usize = 1024;
/// The PCRs quoted, of the SHA-256 bank.
pub const QUOTED_PCRS: [u8; 2] = [7, 11];

/// What a node sends to prove its boot.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// Marshalled `TPMS_ATTEST` and `TPMT_SIGNATURE` of `TPM2_Quote`.
    pub quote: &'a [u8],
    pub signature: &'a [u8],
    /// The PCR values the node states (SHA-256 bank).
    pub pcr7: &'a [u8],
    pub pcr11: &'a [u8],
    /// The TCG2 event log, as the kernel exposes it.
    pub log: &'a [u8],
}

/// PCR 7 and PCR 11 as the TPM quoted them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quoted {
    pub pcr7: [u8; 32],
    pub pcr11: [u8; 32],
    /// The TPM's `resetCount`, `restartCount` and clock `safe` flag in the quote: recorded, not
    /// judged.
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
}

/// Why a proof is refused, and the PCR values when the quote vouches for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub reason: BootReason,
    pub quoted: Option<Quoted>,
}

fn refuse(reason: BootReason) -> Refusal {
    Refusal {
        reason,
        quoted: None,
    }
}

/// The SHA-256 (hex) of an attestation key's marshalled `TPMT_PUBLIC`, as the node's identity
/// records it: the digest of its TPM name.
pub fn ak_sha256(ak_public: &[u8]) -> String {
    torngat_pki::hex_sha256(ak_public)
}

/// The same for a parsed key (its name is the algorithm, then that digest).
pub fn ak_sha256_of(ak: &EccPublic) -> String {
    torngat_pki::hex(ak.name.get(2..).unwrap_or_default())
}

/// The `pcrSelect` bitmap of exactly [`QUOTED_PCRS`], with the trailing zero bytes a TPM may add.
fn selects_exactly_7_and_11(bits: &[u8]) -> bool {
    let mut want = [0u8; 2];
    for pcr in QUOTED_PCRS {
        want[usize::from(pcr / 8)] |= 1 << (pcr % 8);
    }
    bits.len() >= want.len()
        && bits[..want.len()] == want
        && bits[want.len()..].iter().all(|b| *b == 0)
}

fn pcr_digest(pcr7: &[u8], pcr11: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pcr7);
    h.update(pcr11);
    h.finalize().into()
}

/// Checks a proof against `ak` (the node's attestation key), the `nonce` sent, and `policy`. The
/// PCR values when it passes.
pub fn check(
    ak: &EccPublic,
    nonce: &[u8],
    ev: &Evidence<'_>,
    policy: &BootPolicy,
) -> Result<Quoted, Refusal> {
    // 1. The quote.
    if ev.quote.len() > MAX_QUOTE_BYTES || ev.signature.len() > MAX_SIGNATURE_BYTES {
        return Err(refuse(BootReason::MalformedQuote));
    }
    let info = QuoteInfo::parse(ev.quote).map_err(|_| refuse(BootReason::MalformedQuote))?;
    if info.pcr_digest.len() != 32 {
        return Err(refuse(BootReason::MalformedQuote));
    }
    match info.selections.as_slice() {
        [(TPM_ALG_SHA256, bits)] if selects_exactly_7_and_11(bits) => {}
        _ => return Err(refuse(BootReason::PcrSelection)),
    }
    let sig =
        wire::parse_ecdsa_signature(ev.signature).map_err(|_| refuse(BootReason::Signature))?;
    let key = ak
        .verifying_key()
        .map_err(|_| refuse(BootReason::Signature))?;
    key.verify(ev.quote, &sig)
        .map_err(|_| refuse(BootReason::Signature))?;
    if !ct_eq(&info.extra_data, nonce) {
        return Err(refuse(BootReason::Nonce));
    }

    // 2. The log, bound to the quote.
    if ev.log.is_empty() {
        return Err(refuse(BootReason::NoLog));
    }
    if ev.log.len() > MAX_LOG_BYTES {
        return Err(refuse(BootReason::LogTooLarge));
    }
    let log = torngat_boottrust::eventlog::parse(ev.log).map_err(|e| {
        refuse(match e {
            torngat_boottrust::Error::TooLarge(_) => BootReason::LogTooLarge,
            _ => BootReason::MalformedLog,
        })
    })?;
    let stated = |b: &[u8]| <[u8; 32]>::try_from(b).ok();
    let (Some(stated7), Some(pcr11)) = (stated(ev.pcr7), stated(ev.pcr11)) else {
        return Err(refuse(BootReason::DigestMismatch));
    };
    let pcr7 = log.replay(7);
    if pcr_digest(&pcr7, &pcr11) != info.pcr_digest.as_slice() {
        return Err(
            if pcr_digest(&stated7, &pcr11) == info.pcr_digest.as_slice() {
                Refusal {
                    reason: BootReason::LogMismatch,
                    quoted: Some(Quoted {
                        pcr7: stated7,
                        pcr11,
                        reset_count: info.reset_count,
                        restart_count: info.restart_count,
                        safe: info.safe,
                    }),
                }
            } else {
                refuse(BootReason::DigestMismatch)
            },
        );
    }
    let quoted = Quoted {
        pcr7,
        pcr11,
        reset_count: info.reset_count,
        restart_count: info.restart_count,
        safe: info.safe,
    };
    let refused = |reason| Refusal {
        reason,
        quoted: Some(quoted),
    };

    // 3. What PCR 7's events say of Secure Boot, against the policy.
    let state = torngat_boottrust::state::secure_boot_state(&log)
        .map_err(|_| refused(BootReason::UnsupportedLog))?;
    if !state.enabled {
        return Err(refused(BootReason::SecureBootOff));
    }
    for (lists, accepted, reason) in [
        (&state.pk, &policy.pk, BootReason::ForeignPk),
        (&state.kek, &policy.kek, BootReason::ForeignKek),
        (&state.db, &policy.db, BootReason::ForeignDb),
    ] {
        if !certificates(lists).is_some_and(|certs| certs.is_subset(accepted)) {
            return Err(refused(reason));
        }
    }
    if state.authorities.is_empty() {
        return Err(refused(BootReason::UnsupportedLog));
    }
    let db_certs = state
        .db
        .iter()
        .filter(|l| l.signature_type == SignatureType::X509)
        .flat_map(|l| &l.entries)
        .collect::<Vec<_>>();
    for a in &state.authorities {
        // The firmware measures only db entries; one that is not in the measured db is a log
        // this check does not understand.
        if !db_certs
            .iter()
            .any(|e| e.owner == a.owner && e.data == a.data)
        {
            return Err(refused(BootReason::UnsupportedLog));
        }
        if !policy.boot.contains(&torngat_pki::hex_sha256(&a.data)) {
            return Err(refused(BootReason::ForeignSigner));
        }
    }
    Ok(quoted)
}

/// The SHA-256 (hex) of every certificate of `lists`; `None` if one of its entries is not an
/// X.509 certificate.
fn certificates(lists: &[SignatureList]) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for l in lists {
        if l.signature_type != SignatureType::X509 {
            return None;
        }
        for e in &l.entries {
            out.insert(torngat_pki::hex_sha256(&e.data));
        }
    }
    Some(out)
}

/// The Secure Boot certificates a boot event log shows, as a [`BootPolicy`] lists them: those of
/// PK, KEK and db, and those that verified boot components. For `torngatd init`, which records
/// those of its own boot: the log is taken as it is (the operator is the trust root there).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signers {
    pub pk: BTreeSet<String>,
    pub kek: BTreeSet<String>,
    pub db: BTreeSet<String>,
    pub boot: BTreeSet<String>,
    /// The subject of each certificate, by its SHA-256, for people ([`subject_text`]).
    pub subjects: std::collections::BTreeMap<String, String>,
}

/// Most characters of a certificate subject shown.
pub const MAX_SUBJECT_CHARS: usize = 120;

/// A certificate's subject, for people to tell a vendor's certificate from a test key: at most
/// [`MAX_SUBJECT_CHARS`] characters, control and hidden characters escaped. Public data.
pub fn subject_text(cert_der: &[u8]) -> String {
    let subject = match x509_parser::parse_x509_certificate(cert_der) {
        Ok((_, c)) => c.subject().to_string(),
        Err(_) => return "(not a certificate)".into(),
    };
    let mut out = String::new();
    for (i, c) in subject.chars().enumerate() {
        if i == MAX_SUBJECT_CHARS {
            out += "...";
            break;
        }
        if torngat_api::is_hidden(c) {
            out.extend(c.escape_unicode());
        } else {
            out.extend([c]);
        }
    }
    out
}

/// The signers of the boot `log` shows, or why it cannot be read for them (Secure Boot off, an
/// entry that is not a certificate, a log the check does not understand).
pub fn signers_of(log: &[u8]) -> Result<Signers, BootReason> {
    if log.len() > MAX_LOG_BYTES {
        return Err(BootReason::LogTooLarge);
    }
    let log = torngat_boottrust::eventlog::parse(log).map_err(|_| BootReason::MalformedLog)?;
    let state = torngat_boottrust::state::secure_boot_state(&log)
        .map_err(|_| BootReason::UnsupportedLog)?;
    if !state.enabled {
        return Err(BootReason::SecureBootOff);
    }
    if state.authorities.is_empty() {
        return Err(BootReason::UnsupportedLog);
    }
    let subjects = [&state.pk, &state.kek, &state.db]
        .into_iter()
        .flatten()
        .flat_map(|l| &l.entries)
        .map(|e| e.data.as_slice())
        .chain(state.authorities.iter().map(|a| a.data.as_slice()))
        .map(|der| (torngat_pki::hex_sha256(der), subject_text(der)))
        .collect();
    Ok(Signers {
        pk: certificates(&state.pk).ok_or(BootReason::ForeignPk)?,
        kek: certificates(&state.kek).ok_or(BootReason::ForeignKek)?,
        db: certificates(&state.db).ok_or(BootReason::ForeignDb)?,
        boot: state
            .authorities
            .iter()
            .map(|a| torngat_pki::hex_sha256(&a.data))
            .collect(),
        subjects,
    })
}

/// How long a nonce sent for a boot attestation stays good, and how many may be outstanding.
pub const NONCE_TTL: Duration = Duration::from_secs(120);
pub const MAX_NONCES: usize = 256;

/// Nonces sent for boot attestations whose requests have not ended. What ties an answer to its request
/// is [`check`]'s comparison of the quote's qualifying data with the nonce sent for it; this store
/// bounds how many requests are outstanding ([`MAX_NONCES`]) and how old a nonce may be
/// ([`NONCE_TTL`]), and [`Nonces::redeem`] takes a nonce out, so that it is not good again.
/// Nonces are not secret (they travel in the clear in the request).
#[derive(Debug, Default)]
pub struct Nonces {
    issued: Mutex<Vec<([u8; 32], Instant)>>,
}

impl Nonces {
    /// A fresh nonce (32 bytes from the system's CSPRNG); `None` while [`MAX_NONCES`] are
    /// outstanding.
    pub fn issue(&self, now: Instant) -> Result<Option<[u8; 32]>, AttestError> {
        let mut issued = self.issued.lock().unwrap_or_else(PoisonError::into_inner);
        issued.retain(|(_, t)| now.saturating_duration_since(*t) < NONCE_TTL);
        if issued.len() >= MAX_NONCES {
            return Ok(None);
        }
        let nonce = torngat_pki::random::<32>().map_err(|_| AttestError::Random)?;
        issued.extend([(nonce, now)]);
        Ok(Some(nonce))
    }

    /// Takes `nonce` if it was issued less than [`NONCE_TTL`] before `now` and not taken yet.
    pub fn redeem(&self, nonce: &[u8], now: Instant) -> bool {
        let mut issued = self.issued.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(i) = issued.iter().position(|(n, _)| ct_eq(n, nonce)) else {
            return false;
        };
        let (_, t) = issued.swap_remove(i);
        now.saturating_duration_since(t) < NONCE_TTL
    }
}

#[cfg(test)]
mod tests;
