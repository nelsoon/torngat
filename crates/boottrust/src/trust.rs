//! Whether the firmware's Secure Boot lists admit an image signer, judged on the lists' bytes.

use sha2::Digest as _;

use crate::efivar::{SignatureList, SignatureType, parse_esl};
use crate::{Error, Result, der};

/// The SHA-256 of a certificate's TBSCertificate, as an `EFI_CERT_X509_SHA256` dbx entry lists it.
pub fn tbs_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(crate::sha256(&[der::tbs_certificate(cert_der)?]))
}

/// True when `db` (the variable's contents) holds `cert_der` itself as an X.509 entry, and `dbx`
/// holds neither the certificate nor the SHA-256, SHA-384 or SHA-512 of its TBSCertificate.
///
/// Only that one certificate is judged:
/// - a CA in db that issued it does not count (the answer is then `false`, the safe side);
/// - a dbx entry for an intermediate CA in its chain is not seen, nor one for another
///   certificate the signature carries ([`crate::pe::signer`] returns only the signer's);
/// - image hashes in db and dbx, and dbx revocation times, are not looked at (any listed TBS hash
///   counts as revoked).
///
/// An `Err` (malformed lists or certificate) means "cannot tell": treat it as "not accepted".
pub fn firmware_accepts(db: &[u8], dbx: &[u8], cert_der: &[u8]) -> Result<bool> {
    der::tbs_certificate(cert_der)?;
    let in_db = parse_esl(db)?
        .iter()
        .filter(|l| l.signature_type == SignatureType::X509)
        .flat_map(|l| &l.entries)
        .any(|e| e.data == cert_der);
    Ok(in_db && !revoked(&parse_esl(dbx)?, SignatureType::X509, cert_der)?)
}

/// Whether `dbx` revokes a db entry of type `entry_type` with data `data`: a certificate by
/// itself or by the hash of its TBSCertificate, an image hash by itself. Other entry types are
/// not supported.
pub(crate) fn revoked(
    dbx: &[SignatureList],
    entry_type: SignatureType,
    data: &[u8],
) -> Result<bool> {
    let listed = |t: SignatureType, matches: &dyn Fn(&[u8]) -> bool| {
        dbx.iter()
            .filter(|l| l.signature_type == t)
            .flat_map(|l| &l.entries)
            .any(|e| matches(&e.data))
    };
    match entry_type {
        SignatureType::X509 => {
            let tbs = der::tbs_certificate(data)?;
            // X509_SHA* entries are the hash, then a revocation time.
            let sha256 = sha2::Sha256::digest(tbs);
            let sha384 = sha2::Sha384::digest(tbs);
            let sha512 = sha2::Sha512::digest(tbs);
            Ok(listed(SignatureType::X509, &|e| e == data)
                || listed(SignatureType::X509Sha256, &|e| e.starts_with(&sha256))
                || listed(SignatureType::X509Sha384, &|e| e.starts_with(&sha384))
                || listed(SignatureType::X509Sha512, &|e| e.starts_with(&sha512)))
        }
        SignatureType::Sha256 => Ok(listed(SignatureType::Sha256, &|e| e == data)),
        _ => Err(Error::Unsupported("db entry type")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::efivar::SignatureData;

    const SIGNER: &[u8] = include_bytes!("../tests/fixtures/signer.der");

    fn list(t: SignatureType, data: Vec<u8>) -> SignatureList {
        SignatureList {
            signature_type: t,
            header: Vec::new(),
            entries: vec![SignatureData {
                owner: crate::Guid::nil(),
                data,
            }],
        }
    }

    #[test]
    fn tbs_hashes_of_each_size_revoke() {
        let tbs = der::tbs_certificate(SIGNER).unwrap();
        let with_time = |h: &[u8]| [h, &[0; 16]].concat();
        for (t, entry) in [
            (
                SignatureType::X509Sha256,
                with_time(&sha2::Sha256::digest(tbs)),
            ),
            (
                SignatureType::X509Sha384,
                with_time(&sha2::Sha384::digest(tbs)),
            ),
            (
                SignatureType::X509Sha512,
                with_time(&sha2::Sha512::digest(tbs)),
            ),
            (SignatureType::X509, SIGNER.to_vec()),
        ] {
            assert!(
                revoked(&[list(t, entry)], SignatureType::X509, SIGNER).unwrap(),
                "{t:?}"
            );
        }
        // Another certificate's hash, and an image hash of the certificate bytes, do not.
        let other = with_time(&sha2::Sha384::digest(b"other"));
        assert!(
            !revoked(
                &[list(SignatureType::X509Sha384, other)],
                SignatureType::X509,
                SIGNER
            )
            .unwrap()
        );
        let image = sha2::Sha256::digest(SIGNER).to_vec();
        assert!(
            !revoked(
                &[list(SignatureType::Sha256, image.clone())],
                SignatureType::X509,
                SIGNER
            )
            .unwrap()
        );
        // An image-hash entry is revoked by the same hash.
        assert!(
            revoked(
                &[list(SignatureType::Sha256, image.clone())],
                SignatureType::Sha256,
                &image
            )
            .unwrap()
        );
        assert!(revoked(&[], SignatureType::X509Sha256, &image).is_err());
    }
}
