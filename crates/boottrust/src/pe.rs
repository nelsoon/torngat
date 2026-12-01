//! The signer certificate of a PE/COFF image's Authenticode signature (the attribute certificate
//! table, PE/COFF specification §4.7). DER parsing only: neither the signature nor the image hash
//! is checked.
//!
//! Only the shape `sbsign` writes is accepted: one `WIN_CERT_TYPE_PKCS_SIGNED_DATA` entry, one
//! SignerInfo identified by issuer and serial number. Anything else (a second signature, a
//! `WIN_CERT_TYPE_EFI_GUID` entry, several SignerInfos, a subject key identifier) is refused:
//! firmware might accept such an image through a signer this module did not report.

use crate::der::{self, CONTEXT_0, INTEGER, OID, SEQUENCE, SET};
use crate::read::Reader;
use crate::{Error, Result};

/// Largest image accepted (a UKI is about 90 MiB today; nothing is copied).
pub const MAX_IMAGE_SIZE: usize = 1 << 30;
/// Most certificates in the signature (sbsign writes the signer and any `--addcert` ones).
pub const MAX_CERTIFICATES: usize = 64;

const IMAGE_DIRECTORY_ENTRY_SECURITY: u32 = 4;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// id-signedData, 1.2.840.113549.1.7.2.
const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// `[1]` constructed: the SignedData `crls`.
const CONTEXT_1: u8 = 0xA1;

/// The certificate (DER) of the image's one Authenticode signer, matched by the SignerInfo's
/// issuer and serial number among the certificates the signature carries; `None` for an unsigned
/// image. Other certificates in the signature (intermediates) are not returned.
pub fn signer(image: &[u8]) -> Result<Option<Vec<u8>>> {
    const WHAT: &str = "PE image";
    if image.len() > MAX_IMAGE_SIZE {
        return Err(Error::TooLarge(WHAT));
    }
    let mut dos = Reader::new(image, WHAT);
    if dos.take(2)? != b"MZ" {
        return Err(Error::Malformed(WHAT));
    }
    dos.take(0x3A)?;
    let pe_offset = dos.u32()? as usize;
    let mut r = Reader::new(image.get(pe_offset..).ok_or(Error::Truncated(WHAT))?, WHAT);
    if r.take(4)? != b"PE\0\0" {
        return Err(Error::Malformed(WHAT));
    }
    r.take(16)?; // Machine … NumberOfSymbols
    let optional_size = usize::from(r.u16()?);
    r.take(2)?; // Characteristics
    let mut opt = Reader::new(r.take(optional_size)?, WHAT);
    let directories_at = match opt.u16()? {
        0x10B => 92,  // PE32
        0x20B => 108, // PE32+
        _ => return Err(Error::Unsupported(WHAT)),
    };
    opt.take(directories_at - 2)?;
    let count = opt.u32()?;
    if count <= IMAGE_DIRECTORY_ENTRY_SECURITY {
        return Ok(None);
    }
    opt.take(8 * IMAGE_DIRECTORY_ENTRY_SECURITY as usize)?;
    // The security directory holds a file offset, not an RVA.
    let offset = opt.u32()? as usize;
    let size = opt.u32()? as usize;
    if size == 0 {
        return Ok(None);
    }
    let table = offset
        .checked_add(size)
        .and_then(|end| image.get(offset..end))
        .ok_or(Error::Truncated("PE certificate table"))?;
    certificate_table(table).map(Some)
}

/// The one entry of the certificate table, and its signer.
fn certificate_table(table: &[u8]) -> Result<Vec<u8>> {
    const WHAT: &str = "PE certificate table";
    let mut r = Reader::new(table, WHAT);
    let length = r.u32()? as usize;
    let revision = r.u16()?;
    let cert_type = r.u16()?;
    let content = r.take(length.checked_sub(8).ok_or(Error::Malformed(WHAT))?)?;
    if revision != WIN_CERT_REVISION_2_0 || cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
        return Err(Error::Unsupported(
            "PE signature other than PKCS#7 SignedData",
        ));
    }
    // Entries are 8-byte aligned and dwLength may leave the padding out; more is another entry.
    match r.rest() {
        rest if rest.len() >= 8 => Err(Error::Unsupported("PE image with more than one signature")),
        rest if rest.iter().any(|&b| b != 0) => Err(Error::Malformed(WHAT)),
        _ => signed_data_signer(content),
    }
}

/// The signer certificate of a ContentInfo holding a PKCS#7 SignedData (RFC 2315 §9.1). Bytes
/// after the ContentInfo (Authenticode padding) are ignored.
fn signed_data_signer(content_info: &[u8]) -> Result<Vec<u8>> {
    const WHAT: &str = "Authenticode signature";
    let (ci, _) = der::expect(content_info, SEQUENCE, WHAT)?;
    let (oid, rest) = der::expect(ci.content, OID, WHAT)?;
    if oid.content != SIGNED_DATA {
        return Err(Error::Unsupported(WHAT));
    }
    let explicit = der::only(rest, CONTEXT_0, WHAT)?;
    let signed_data = der::only(explicit, SEQUENCE, WHAT)?;
    let (_, rest) = der::expect(signed_data, INTEGER, WHAT)?; // version
    let (_, rest) = der::expect(rest, SET, WHAT)?; // digestAlgorithms
    let (_, mut rest) = der::expect(rest, SEQUENCE, WHAT)?; // contentInfo (SpcIndirectDataContent)
    let mut bag: &[u8] = &[];
    let (mut next, mut after) = der::read(rest, WHAT)?;
    if next.tag == CONTEXT_0 {
        bag = next.content;
        rest = after;
        (next, after) = der::read(rest, WHAT)?;
    }
    if next.tag == CONTEXT_1 {
        (next, after) = der::read(after, WHAT)?; // crls
    }
    if next.tag != SET || !after.is_empty() {
        return Err(Error::Malformed(WHAT));
    }
    let signer_info = match der::read(next.content, WHAT)? {
        (si, []) if si.tag == SEQUENCE => si.content,
        (_, []) => return Err(Error::Malformed(WHAT)),
        _ => {
            return Err(Error::Unsupported(
                "Authenticode signature with more than one signer",
            ));
        }
    };
    let (_, rest) = der::expect(signer_info, INTEGER, WHAT)?; // version
    let (sid, _) = der::read(rest, WHAT)?;
    if sid.tag != SEQUENCE {
        return Err(Error::Unsupported(
            "Authenticode signer by subject key identifier",
        ));
    }
    let (issuer, rest) = der::expect(sid.content, SEQUENCE, WHAT)?;
    let serial = der::only(rest, INTEGER, WHAT)?;

    let mut signer = None;
    let mut count = 0;
    while !bag.is_empty() {
        let (cert, rest) = der::read(bag, WHAT)?;
        bag = rest;
        if cert.tag != SEQUENCE {
            continue; // other CertificateChoices
        }
        count += 1;
        if count > MAX_CERTIFICATES {
            return Err(Error::TooLarge(WHAT));
        }
        if issuer_and_serial(cert.raw)? == (issuer.raw, serial) {
            if signer.is_some_and(|s: &[u8]| s != cert.raw) {
                return Err(Error::Malformed(
                    "Authenticode signature: two certificates for the signer",
                ));
            }
            signer = Some(cert.raw);
        }
    }
    signer.map(<[u8]>::to_vec).ok_or(Error::Malformed(
        "Authenticode signature: no certificate for the signer",
    ))
}

/// A certificate's issuer (whole Name element) and serial number (INTEGER content).
fn issuer_and_serial(cert: &[u8]) -> Result<(&[u8], &[u8])> {
    const WHAT: &str = "certificate";
    let tbs = der::only(der::tbs_certificate(cert)?, SEQUENCE, WHAT)?;
    let (first, mut rest) = der::read(tbs, WHAT)?;
    let serial = if first.tag == CONTEXT_0 {
        let (serial, after) = der::expect(rest, INTEGER, WHAT)?; // after the version
        rest = after;
        serial
    } else if first.tag == INTEGER {
        first
    } else {
        return Err(Error::Malformed(WHAT));
    };
    let (_, rest) = der::expect(rest, SEQUENCE, WHAT)?; // signature algorithm
    let (issuer, _) = der::expect(rest, SEQUENCE, WHAT)?;
    Ok((issuer.raw, serial.content))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SIGNER: &[u8] = include_bytes!("../tests/fixtures/signer.der");
    const EXTRA: &[u8] = include_bytes!("../tests/fixtures/extra.der");

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = match content.len() {
            n @ 0..=0x7F => vec![n as u8],
            n @ 0x80..=0xFF => vec![0x81, n as u8],
            n @ 0x100..=0xFFFF => vec![0x82, (n >> 8) as u8, n as u8],
            n => vec![0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8],
        };
        [&[tag][..], &len, content].concat()
    }

    fn signer_info(cert: &[u8]) -> Vec<u8> {
        let (issuer, serial) = issuer_and_serial(cert).unwrap();
        let sid = tlv(SEQUENCE, &[issuer, &tlv(INTEGER, serial)].concat());
        tlv(SEQUENCE, &[tlv(INTEGER, &[1]), sid].concat())
    }

    /// A ContentInfo with SignedData carrying `certs` and `signer_infos` (no real signature).
    fn content_info(certs: &[&[u8]], signer_infos: &[Vec<u8>]) -> Vec<u8> {
        let signed = [
            tlv(INTEGER, &[1]),
            tlv(SET, &[]),
            tlv(SEQUENCE, &tlv(OID, &[0x2B, 6, 1])),
            tlv(CONTEXT_0, &certs.concat()),
            tlv(SET, &signer_infos.concat()),
        ]
        .concat();
        let explicit = tlv(CONTEXT_0, &tlv(SEQUENCE, &signed));
        tlv(SEQUENCE, &[tlv(OID, SIGNED_DATA), explicit].concat())
    }

    #[test]
    fn the_signer_is_the_certificate_its_signer_info_names() {
        let si = signer_info(SIGNER);
        assert_eq!(
            signed_data_signer(&content_info(&[EXTRA, SIGNER], std::slice::from_ref(&si))).unwrap(),
            SIGNER
        );
        assert_eq!(
            signed_data_signer(&content_info(&[SIGNER, EXTRA], std::slice::from_ref(&si))).unwrap(),
            SIGNER
        );
        assert_eq!(
            signed_data_signer(&content_info(&[EXTRA], &[signer_info(EXTRA)])).unwrap(),
            EXTRA
        );
        assert_eq!(
            signed_data_signer(&content_info(&[EXTRA], std::slice::from_ref(&si))),
            Err(Error::Malformed(
                "Authenticode signature: no certificate for the signer"
            ))
        );
        assert_eq!(
            signed_data_signer(&content_info(
                &[SIGNER, EXTRA],
                &[si.clone(), signer_info(EXTRA)]
            )),
            Err(Error::Unsupported(
                "Authenticode signature with more than one signer"
            ))
        );
        assert!(
            signed_data_signer(&content_info(&[SIGNER], &[])).is_err(),
            "no signer"
        );
    }

    #[test]
    fn a_subject_key_identifier_signer_is_refused() {
        let ski = tlv(
            SEQUENCE,
            &[tlv(INTEGER, &[3]), tlv(0x80, &[1; 20])].concat(),
        );
        assert_eq!(
            signed_data_signer(&content_info(&[SIGNER], &[ski])),
            Err(Error::Unsupported(
                "Authenticode signer by subject key identifier"
            ))
        );
    }

    #[test]
    fn the_certificate_bag_is_bounded() {
        let si = signer_info(SIGNER);
        let mut certs = vec![EXTRA; MAX_CERTIFICATES - 1];
        certs.push(SIGNER);
        assert_eq!(
            signed_data_signer(&content_info(&certs, std::slice::from_ref(&si))).unwrap(),
            SIGNER
        );
        certs.push(EXTRA);
        assert_eq!(
            signed_data_signer(&content_info(&certs, &[si])),
            Err(Error::TooLarge("Authenticode signature"))
        );
    }

    #[test]
    fn the_table_holds_one_signed_data_entry() {
        let ci = content_info(&[SIGNER], &[signer_info(SIGNER)]);
        let entry = |cert_type: u16| {
            let len = 8 + ci.len();
            let mut e = [
                &(len as u32).to_le_bytes()[..],
                &0x0200u16.to_le_bytes(),
                &cert_type.to_le_bytes(),
                &ci,
            ]
            .concat();
            e.resize(len.next_multiple_of(8), 0);
            e
        };
        assert_eq!(certificate_table(&entry(2)).unwrap(), SIGNER);
        assert_eq!(
            certificate_table(&[entry(2), entry(2)].concat()),
            Err(Error::Unsupported("PE image with more than one signature"))
        );
        assert_eq!(
            certificate_table(&entry(0x0EF1)),
            Err(Error::Unsupported(
                "PE signature other than PKCS#7 SignedData"
            ))
        );
    }
}
