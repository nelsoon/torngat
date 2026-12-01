//! The UKI of an update: signed by the image certificate (Authenticode), and its sections those of
//! a UKI for this node.

use crate::cert::ImageCertificate;
use crate::cmdline::Mode;
use crate::der::{self, OCTET_STRING, OID, SEQUENCE};
use crate::pe::Pe;
use crate::pkcs7::{SHA256, SPC_INDIRECT_DATA, SignedData};
use crate::{Refusal, RootHash, Section, Signed, cmdline, layout, osrel};

/// Largest `.pcrpkey` section (a PEM RSA 4096 public key is about 800 bytes).
pub const MAX_PCRPKEY_SIZE: usize = 4096;

/// SPC_PE_IMAGE_DATAOBJ, 1.3.6.1.4.1.311.2.1.15.
const SPC_PE_IMAGE_DATA: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F];

/// The image digest an Authenticode SpcIndirectDataContent states: SEQUENCE { SEQUENCE {
/// SPC_PE_IMAGE_DATAOBJ, SpcPeImageData }, DigestInfo { sha256, OCTET STRING } }.
fn stated_digest(spc: &[u8]) -> Result<&[u8], Refusal> {
    let m = Refusal::SignatureMalformed(Signed::Uki);
    let u = Refusal::SignatureUnsupported(Signed::Uki);
    let (data, rest) = der::expect(spc, SEQUENCE, m)?;
    let (kind, _) = der::expect(data.content, OID, m)?;
    if kind.content != SPC_PE_IMAGE_DATA {
        return Err(u);
    }
    let digest_info = der::only(rest, SEQUENCE, m)?;
    let (alg, rest) = der::expect(digest_info, SEQUENCE, m)?;
    if !der::is_algorithm(alg.content, SHA256) {
        return Err(u);
    }
    match der::only(rest, OCTET_STRING, m)? {
        d if d.len() == 32 => Ok(d),
        _ => Err(m),
    }
}

/// Checks a UKI and returns the root hash of `/usr` its command line names:
/// - one Authenticode signature (SHA-256, RSA PKCS#1 v1.5) by `trusted` itself, carrying that
///   certificate only, over this file's Authenticode digest; a development signer on a node whose
///   certificate is not one is refused before the signer is compared;
/// - `.cmdline`: `image/check-cmdline.sh`'s rules, a line of at most 2047 bytes, one `usrhash=`;
///   the rules are the development ones (a `torngat.test.` switch is allowed) when `trusted` is a
///   development certificate and the release ones otherwise: the mode comes from the node's own
///   certificate, never from the UKI;
/// - `.osrel`: `IMAGE_VERSION` is `version`, and the one `TORNGAT_LAYOUT` line states the
///   supported layout ([`layout::LAYOUT`]);
/// - `.pcrpkey`: byte for byte `pcr_public_key`, the running PCR policy key.
///
/// One part of [`crate::check`], public for tests: only that gives a [`crate::Verified`].
pub fn check(
    uki: &[u8],
    trusted: &ImageCertificate,
    pcr_public_key: &[u8],
    version: &str,
) -> Result<RootHash, Refusal> {
    let pe = Pe::parse(uki)?;
    let sd = SignedData::parse(pe.signature, Signed::Uki)?;
    sd.expect_content(SPC_INDIRECT_DATA, false)?;
    let spc = sd
        .content
        .ok_or(Refusal::SignatureUnsupported(Signed::Uki))?;
    if spc.tag != SEQUENCE {
        return Err(Refusal::SignatureMalformed(Signed::Uki));
    }
    // PKCS#7 digests only the content octets of the content, not its tag and length.
    sd.verify(trusted, spc.content, true, true)?;
    if stated_digest(spc.content)? != pe.digest() {
        return Err(Refusal::UkiDigestMismatch);
    }

    let mode = if trusted.is_development() {
        Mode::Development
    } else {
        Mode::Release
    };
    let usrhash = cmdline::check(pe.section(Section::Cmdline)?, mode)?;
    let osrel = pe.section(Section::Osrel)?;
    if osrel::image_version(osrel)? != version {
        return Err(Refusal::OsrelVersionMismatch);
    }
    if osrel::layout(osrel)? != layout::LAYOUT {
        return Err(Refusal::LayoutUnsupported);
    }
    pcr_key(pe.section(Section::Pcrpkey)?, pcr_public_key)?;
    Ok(usrhash)
}

/// The `.pcrpkey` section, at most [`MAX_PCRPKEY_SIZE`] bytes, is the running key byte for byte.
fn pcr_key(section: &[u8], running: &[u8]) -> Result<(), Refusal> {
    if section.len() > MAX_PCRPKEY_SIZE {
        return Err(Refusal::SectionTooLarge(Section::Pcrpkey));
    }
    if section != running {
        return Err(Refusal::PcrKeyMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pcrpkey_section_is_bounded() {
        let at = vec![b'k'; MAX_PCRPKEY_SIZE];
        assert_eq!(pcr_key(&at, &at), Ok(()));
        let over = vec![b'k'; MAX_PCRPKEY_SIZE + 1];
        assert_eq!(
            pcr_key(&over, &over),
            Err(Refusal::SectionTooLarge(Section::Pcrpkey))
        );
        assert_eq!(pcr_key(&at, &over), Err(Refusal::PcrKeyMismatch));
    }
}
