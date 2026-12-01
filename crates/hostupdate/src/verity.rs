//! The `usr-verity-sig` partition of a slot: the root hash of `/usr`, signed.
//!
//! `systemd-repart` writes it as one line of JSON, then NULs to the end of the partition (16 KiB in
//! layout 1). The same form `check-extensions` requires of an extension's signature partition:
//! exactly `{"rootHash":"<64 hex>","certificateFingerprint":"<64 hex>","signature":"<base64>"}`,
//! no other key, order, space, escape or newline. The signature is a detached PKCS#7 SignedData
//! over the root hash as lowercase hex text (what dm-verity verifies), by the image certificate.

use base64::Engine as _;

use crate::cert::ImageCertificate;
use crate::pkcs7::{DATA, SignedData};
use crate::{Refusal, RootHash, Signed};

/// The size of a `usr-verity-sig` partition in layout 1, and so of its file in the bundle.
pub const VERITY_SIG_SIZE: usize = 16 * 1024;

/// `rest` starting with `key`: the text up to the next `"`, and what follows that quote.
fn field<'a>(rest: &'a [u8], key: &str) -> Option<(&'a [u8], &'a [u8])> {
    let rest = rest.strip_prefix(key.as_bytes())?;
    let close = rest.iter().position(|&b| b == b'"')?;
    Some((&rest[..close], &rest[close + 1..]))
}

/// Checks a signature partition's contents against the UKI's `usrhash=` and the image
/// certificate. One part of [`crate::check`], public for tests: only that gives a
/// [`crate::Verified`].
pub fn check(
    partition: &[u8],
    trusted: &ImageCertificate,
    usrhash: &RootHash,
) -> Result<(), Refusal> {
    if partition.len() != VERITY_SIG_SIZE {
        return Err(Refusal::VeritySigSize);
    }
    let end = partition
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(partition.len());
    let (json, zeros) = partition.split_at(end);
    if zeros.iter().any(|&b| b != 0) {
        return Err(Refusal::VeritySigFormat);
    }
    let hex64 =
        |v: &[u8]| v.len() == 64 && v.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let parsed = field(json, "{\"rootHash\":\"").and_then(|(root, rest)| {
        let (fingerprint, rest) = field(rest, ",\"certificateFingerprint\":\"")?;
        let (signature, rest) = field(rest, ",\"signature\":\"")?;
        (rest == b"}" && hex64(root) && hex64(fingerprint)).then_some((
            root,
            fingerprint,
            signature,
        ))
    });
    let (root, fingerprint, signature) = parsed.ok_or(Refusal::VeritySigFormat)?;
    // Canonical base64 only: padding as required, no line breaks, no stray bits.
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .map_err(|_| Refusal::VeritySigFormat)?;

    let sd = SignedData::parse(&signature, Signed::VeritySig)?;
    sd.expect_content(DATA, true)?;
    sd.verify(trusted, root, false, false)?;
    if root != usrhash.to_string().as_bytes() {
        return Err(Refusal::VerityRootHashMismatch);
    }
    let want: String = trusted
        .sha256()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if fingerprint != want.as_bytes() {
        return Err(Refusal::VerityFingerprintMismatch);
    }
    Ok(())
}
