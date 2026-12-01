//! The node's own image certificate (`/usr/lib/verity.d/torngat.crt` of the running, verified
//! `/usr`): the only signer an update is checked against.

use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use sha2::Digest as _;

use crate::Refusal;
use crate::der::{self, CONTEXT_0, INTEGER, SEQUENCE, SET};

/// Largest certificate file read (PEM); the image's is under 2 KiB.
pub const MAX_CERTIFICATE_SIZE: usize = 64 * 1024;
/// RSA key sizes accepted for the image key: `image/build.sh` and `docs/RELEASING.md` make RSA
/// 3072 keys; 2048 to 4096 bits is the range the firmware and the kernel are known to verify.
pub const MIN_RSA_BITS: usize = 2048;
pub const MAX_RSA_BITS: usize = 4096;
/// Most attributes read in a certificate name (ours have one or two).
pub const MAX_NAME_ATTRIBUTES: usize = 64;

/// The trusted image certificate, read once.
pub struct ImageCertificate {
    pub(crate) der: Vec<u8>,
    /// The issuer Name (whole element) and serial number (INTEGER content): what a PKCS#7
    /// SignerInfo names its signer by.
    pub(crate) issuer: Vec<u8>,
    pub(crate) serial: Vec<u8>,
    pub(crate) key: rsa::PublicKey,
    pub(crate) development: bool,
}

/// No key material, not even public: only whether it is a development certificate.
impl std::fmt::Debug for ImageCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageCertificate")
            .field("development", &self.development)
            .finish_non_exhaustive()
    }
}

impl ImageCertificate {
    /// From the certificate file as `image/build.sh` installs it: exactly one PEM `CERTIFICATE`
    /// and nothing else but white space before and after it.
    pub fn from_pem(pem: &[u8]) -> Result<Self, Refusal> {
        if pem.len() > MAX_CERTIFICATE_SIZE {
            return Err(Refusal::CertificateMalformed);
        }
        // `pem` skips any text around its blocks: only whitespace may surround the one block.
        let text = pem.trim_ascii();
        if !(text.starts_with(b"-----BEGIN CERTIFICATE-----")
            && text.ends_with(b"-----END CERTIFICATE-----"))
        {
            return Err(Refusal::CertificateMalformed);
        }
        match pem::parse_many(text).as_deref() {
            Ok([one]) if one.tag() == "CERTIFICATE" => Self::from_der(one.contents()),
            _ => Err(Refusal::CertificateMalformed),
        }
    }

    /// From a DER X.509 certificate with an RSA key of [`MIN_RSA_BITS`] to [`MAX_RSA_BITS`].
    pub fn from_der(der: &[u8]) -> Result<Self, Refusal> {
        const F: Refusal = Refusal::CertificateMalformed;
        if der.len() > MAX_CERTIFICATE_SIZE {
            return Err(F);
        }
        let fields = Fields::parse(der, F)?;
        if !is_rsa_encryption(fields.spki) {
            return Err(Refusal::CertificateKeyUnsupported);
        }
        let key = rsa::PublicKey::from_public_key_der(fields.spki)
            .map_err(|_| Refusal::CertificateKeyUnsupported)?;
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&(key.n().bit_width() as usize)) {
            return Err(Refusal::CertificateKeyUnsupported);
        }
        Ok(Self {
            der: der.to_vec(),
            issuer: fields.issuer.to_vec(),
            serial: fields.serial.to_vec(),
            key,
            development: mentions_development(fields.subject, F)?,
        })
    }

    /// A development certificate: its subject mentions `development` (in any case), the rule
    /// `image/build.sh` applies to the keys it signs with.
    pub fn is_development(&self) -> bool {
        self.development
    }

    /// The SHA-256 of the certificate's DER form (`certificateFingerprint` in a verity signature).
    pub(crate) fn sha256(&self) -> [u8; 32] {
        sha2::Sha256::digest(&self.der).into()
    }
}

/// rsaEncryption, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

/// Whether a SubjectPublicKeyInfo's algorithm is exactly rsaEncryption (parameters NULL or
/// absent), not RSASSA-PSS (whose key carries restrictions this check does not apply) or any
/// other.
fn is_rsa_encryption(spki: &[u8]) -> bool {
    der::only(spki, SEQUENCE, Refusal::CertificateMalformed)
        .and_then(|body| der::expect(body, SEQUENCE, Refusal::CertificateMalformed))
        .is_ok_and(|(alg, _)| der::is_algorithm(alg.content, RSA_ENCRYPTION))
}

/// The parts of a certificate the checks use.
pub(crate) struct Fields<'a> {
    pub(crate) issuer: &'a [u8],
    pub(crate) serial: &'a [u8],
    pub(crate) subject: &'a [u8],
    pub(crate) spki: &'a [u8],
}

impl<'a> Fields<'a> {
    /// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }, nothing
    /// after it; of the TBSCertificate, the fields up to the public key.
    pub(crate) fn parse(cert: &'a [u8], fault: Refusal) -> Result<Self, Refusal> {
        let body = der::only(cert, SEQUENCE, fault)?;
        let (tbs, _) = der::expect(body, SEQUENCE, fault)?;
        let (first, mut rest) = der::read(tbs.content, fault)?;
        let serial = if first.tag == CONTEXT_0 {
            let (serial, after) = der::expect(rest, INTEGER, fault)?;
            rest = after;
            serial
        } else if first.tag == INTEGER {
            first
        } else {
            return Err(fault);
        };
        let (_, rest) = der::expect(rest, SEQUENCE, fault)?; // signature algorithm
        let (issuer, rest) = der::expect(rest, SEQUENCE, fault)?;
        let (_, rest) = der::expect(rest, SEQUENCE, fault)?; // validity
        let (subject, rest) = der::expect(rest, SEQUENCE, fault)?;
        let (spki, _) = der::expect(rest, SEQUENCE, fault)?;
        Ok(Self {
            issuer: issuer.raw,
            serial: serial.content,
            subject: subject.raw,
            spki: spki.raw,
        })
    }
}

/// Whether any attribute value of a Name (whole element) contains `development`, ignoring ASCII
/// case. Values in the string types are read as their characters (BMPString and UniversalString
/// as UTF-16 and UTF-32, the others as bytes); values of other types are not text and are skipped.
pub(crate) fn mentions_development(name: &[u8], fault: Refusal) -> Result<bool, Refusal> {
    const WORD: &[u8] = b"development";
    let mut found = false;
    let mut count = 0;
    let rdns = der::only(name, SEQUENCE, fault)?;
    for rdn in der::elements(rdns, MAX_NAME_ATTRIBUTES, fault, fault)? {
        if rdn.tag != SET {
            return Err(fault);
        }
        for attr in der::elements(rdn.content, MAX_NAME_ATTRIBUTES, fault, fault)? {
            count += 1;
            if count > MAX_NAME_ATTRIBUTES || attr.tag != SEQUENCE {
                return Err(fault);
            }
            let (_, rest) = der::expect(attr.content, der::OID, fault)?;
            let value = match der::read(rest, fault)? {
                (value, []) => value,
                _ => return Err(fault),
            };
            found |= text(value.tag, value.content).is_some_and(|t| {
                t.to_ascii_lowercase()
                    .windows(WORD.len())
                    .any(|w| w == WORD)
            });
        }
    }
    Ok(found)
}

/// A string value's characters as bytes (a character outside ASCII becomes 0xFF), or `None`
/// when `tag` is not a string type.
fn text(tag: u8, content: &[u8]) -> Option<Vec<u8>> {
    let narrow = |c: u32| u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(0xFF);
    match tag {
        // UTF8String, NumericString, PrintableString, TeletexString, IA5String, VisibleString:
        // a byte outside ASCII cannot be part of an ASCII word.
        0x0C | 0x12 | 0x13 | 0x14 | 0x16 | 0x1A => Some(content.to_vec()),
        // BMPString (UTF-16, big-endian) and UniversalString (UTF-32, big-endian).
        0x1E => Some(
            content
                .chunks(2)
                .map(|c| narrow(c.iter().fold(0, |a, &b| (a << 8) | u32::from(b))))
                .collect(),
        ),
        0x1C => Some(
            content
                .chunks(4)
                .map(|c| narrow(c.iter().fold(0, |a, &b| (a << 8) | u32::from(b))))
                .collect(),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const F: Refusal = Refusal::CertificateMalformed;

    use crate::der::tlv;

    /// A Name of one RDN per (string tag, value).
    fn name(values: &[(u8, &[u8])]) -> Vec<u8> {
        let cn = [0x55, 0x04, 0x03];
        let rdns: Vec<u8> = values
            .iter()
            .flat_map(|(tag, v)| {
                tlv(
                    SET,
                    &tlv(SEQUENCE, &[tlv(der::OID, &cn), tlv(*tag, v)].concat()),
                )
            })
            .collect();
        tlv(SEQUENCE, &rdns)
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn utf32(s: &str) -> Vec<u8> {
        s.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect()
    }

    #[test]
    fn development_in_any_string_type_and_case() {
        for (tag, value) in [
            (0x0C, b"OU Development".to_vec()),
            (0x13, b"development".to_vec()),
            (0x14, b"DEVELOPMENT keys".to_vec()),
            (0x16, b"xdevelopmentx".to_vec()),
            (0x1A, b"devELopment".to_vec()),
            (0x1E, utf16("Development")),
            (0x1C, utf32("development")),
        ] {
            assert!(
                mentions_development(&name(&[(0x0C, b"other"), (tag, &value)]), F).unwrap(),
                "{tag:#x}"
            );
        }
    }

    #[test]
    fn no_development_without_the_word() {
        for (tag, value) in [
            (0x0C, b"Torngat image signing".to_vec()),
            (0x0C, b"develop ment".to_vec()),
            (0x0C, "d\u{e9}velopment".as_bytes().to_vec()),
            // A character beyond ASCII whose low byte is 'd' is not 'd'.
            (0x1E, [&[0x01, b'd'][..], &utf16("evelopment")].concat()),
            (0x04, b"development".to_vec()), // an OCTET STRING is not text
        ] {
            assert!(
                !mentions_development(&name(&[(tag, &value)]), F).unwrap(),
                "{tag:#x} {value:?}"
            );
        }
    }

    #[test]
    fn malformed_names_are_refused() {
        let good = name(&[(0x0C, b"x")]);
        for bad in [
            tlv(SEQUENCE, &tlv(SEQUENCE, &[])),       // RDN not a SET
            tlv(SEQUENCE, &tlv(SET, &tlv(SET, &[]))), // attribute not a SEQUENCE
            tlv(SEQUENCE, &tlv(SET, &tlv(SEQUENCE, &tlv(0x0C, b"x")))), // no OID
            [&good[..], &[0]].concat(),               // trailing byte
        ] {
            assert_eq!(mentions_development(&bad, F), Err(F), "{bad:?}");
        }
    }

    #[test]
    fn name_attributes_are_bounded() {
        let at_limit = name(&vec![(0x0C, &b"x"[..]); MAX_NAME_ATTRIBUTES]);
        assert_eq!(mentions_development(&at_limit, F), Ok(false));
        let over = name(&vec![(0x0C, &b"x"[..]); MAX_NAME_ATTRIBUTES + 1]);
        assert_eq!(mentions_development(&over, F), Err(F));
    }

    #[test]
    fn only_rsa_encryption_keys_are_accepted() {
        let pem = include_bytes!("../tests/vectors-add-only/l1-image.crt");
        let der = pem::parse(pem).unwrap().into_contents();
        assert!(ImageCertificate::from_der(&der).is_ok());
        // The key algorithm's OID (the first rsaEncryption in the certificate is the signature's
        // sha256WithRSAEncryption, 1.2.840.113549.1.1.11, which has another last byte; the
        // key's follows the subject) changed to RSASSA-PSS, 1.2.840.113549.1.1.10.
        let at = der
            .windows(RSA_ENCRYPTION.len())
            .rposition(|w| w == RSA_ENCRYPTION)
            .unwrap();
        for (last, want) in [
            (0x0A, Err(Refusal::CertificateKeyUnsupported)),
            (0x07, Err(Refusal::CertificateKeyUnsupported)),
            (0x01, Ok(())),
        ] {
            let mut other = der.clone();
            other[at + RSA_ENCRYPTION.len() - 1] = last;
            assert_eq!(
                ImageCertificate::from_der(&other).map(|_| ()),
                want,
                "{last:#x}"
            );
        }
        assert!(is_rsa_encryption(&crate::der::tlv(
            SEQUENCE,
            &[
                crate::der::tlv(SEQUENCE, &crate::der::tlv(der::OID, RSA_ENCRYPTION)),
                vec![5, 0]
            ]
            .concat()
        )));
    }
}
