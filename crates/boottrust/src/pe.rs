//! The certificates in a PE/COFF image's Authenticode signatures (the attribute certificate table,
//! PE/COFF specification §4.7). DER parsing only: neither the signature nor the image hash is
//! checked.

use crate::der::{self, CONTEXT_0, INTEGER, OID, SEQUENCE, SET};
use crate::read::Reader;
use crate::{Error, Result};

/// Largest image accepted (a UKI is about 90 MiB today).
pub const MAX_IMAGE_SIZE: usize = 1 << 30;
/// Most signatures in the certificate table, and certificates in one signature.
const MAX_SIGNATURES: usize = 16;
const MAX_CERTIFICATES: usize = 64;

const IMAGE_DIRECTORY_ENTRY_SECURITY: u32 = 4;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// id-signedData, 1.2.840.113549.1.7.2.
const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

/// Every certificate (DER) carried by the image's PKCS#7 Authenticode signatures, in table
/// order: the signers' and any intermediates. An unsigned image has none. Other kinds of
/// attribute certificate are skipped.
pub fn signer_certs(image: &[u8]) -> Result<Vec<Vec<u8>>> {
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
        return Ok(Vec::new());
    }
    opt.take(8 * IMAGE_DIRECTORY_ENTRY_SECURITY as usize)?;
    // The security directory holds a file offset, not an RVA.
    let offset = opt.u32()? as usize;
    let size = opt.u32()? as usize;
    if size == 0 {
        return Ok(Vec::new());
    }
    let table = offset
        .checked_add(size)
        .and_then(|end| image.get(offset..end))
        .ok_or(Error::Truncated("PE certificate table"))?;
    certificate_table(table)
}

fn certificate_table(table: &[u8]) -> Result<Vec<Vec<u8>>> {
    const WHAT: &str = "PE certificate table";
    let mut certs = Vec::new();
    let mut r = Reader::new(table, WHAT);
    let mut signatures = 0;
    while !r.is_empty() {
        signatures += 1;
        if signatures > MAX_SIGNATURES {
            return Err(Error::TooLarge(WHAT));
        }
        let length = r.u32()? as usize;
        let revision = r.u16()?;
        let cert_type = r.u16()?;
        let content = r.take(length.checked_sub(8).ok_or(Error::Malformed(WHAT))?)?;
        // Entries are 8-byte aligned; the padding may or may not be counted in dwLength.
        let pad = length.next_multiple_of(8) - length;
        r.take(pad.min(r.rest().len()))?;
        if revision == WIN_CERT_REVISION_2_0 && cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA {
            certs.extend(signed_data_certs(content)?);
        }
    }
    Ok(certs)
}

/// The `certificates` of a ContentInfo holding a PKCS#7 SignedData (RFC 2315 §9.1). Trailing
/// bytes after the ContentInfo (Authenticode padding) are ignored.
fn signed_data_certs(content_info: &[u8]) -> Result<Vec<Vec<u8>>> {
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
    let (_, rest) = der::expect(rest, SEQUENCE, WHAT)?; // contentInfo (SpcIndirectDataContent)
    let (next, _) = der::read(rest, WHAT)?;
    if next.tag != CONTEXT_0 {
        return Ok(Vec::new()); // no certificates
    }
    let mut certs = Vec::new();
    let mut bag = next.content;
    while !bag.is_empty() {
        let (cert, rest) = der::read(bag, WHAT)?;
        bag = rest;
        if cert.tag != SEQUENCE {
            continue; // other CertificateChoices
        }
        if certs.len() == MAX_CERTIFICATES {
            return Err(Error::TooLarge(WHAT));
        }
        certs.push(cert.raw.to_vec());
    }
    Ok(certs)
}
