//! Whether the firmware's Secure Boot lists admit an image signer, judged on the lists' bytes.

use sha2::Digest as _;

use crate::efivar::{SignatureType, parse_esl};
use crate::{Result, der};

/// The SHA-256 of a certificate's TBSCertificate, as an `EFI_CERT_X509_SHA256` dbx entry lists it.
pub fn tbs_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(crate::sha256(&[der::tbs_certificate(cert_der)?]))
}

/// True when `db` (the variable's contents) holds `cert_der` itself as an X.509 entry, and `dbx`
/// holds neither the certificate nor the SHA-256, SHA-384 or SHA-512 of its TBSCertificate. A CA
/// in db that issued the certificate does not count (the answer is then `false`, the safe
/// side); image hashes in db and dbx and dbx revocation times are not looked at. Only the
/// signer certificate is checked: a dbx entry for an intermediate CA in its chain is not seen.
///
/// An `Err` (malformed lists or certificate) means "cannot tell": treat it as "not accepted".
pub fn firmware_accepts(db: &[u8], dbx: &[u8], cert_der: &[u8]) -> Result<bool> {
    let tbs = der::tbs_certificate(cert_der)?;
    let in_db = parse_esl(db)?
        .iter()
        .filter(|l| l.signature_type == SignatureType::X509)
        .flat_map(|l| &l.entries)
        .any(|e| e.data == cert_der);
    if !in_db {
        return Ok(false);
    }
    let sha256 = sha2::Sha256::digest(tbs);
    let sha384 = sha2::Sha384::digest(tbs);
    let sha512 = sha2::Sha512::digest(tbs);
    let revoked = parse_esl(dbx)?.iter().any(|list| {
        let listed: &[u8] = match list.signature_type {
            SignatureType::X509 => cert_der,
            SignatureType::X509Sha256 => &sha256,
            SignatureType::X509Sha384 => &sha384,
            SignatureType::X509Sha512 => &sha512,
            SignatureType::Sha256 | SignatureType::Other(_) => return false,
        };
        // X509 entries are the whole certificate; X509_SHA* entries are the hash, then a time.
        list.entries.iter().any(|e| match list.signature_type {
            SignatureType::X509 => e.data == listed,
            _ => e.data.starts_with(listed),
        })
    });
    Ok(!revoked)
}
