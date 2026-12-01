//! PKCS#7 SignedData (RFC 2315 §9) as `sbsign` writes it for Authenticode and as
//! `systemd-repart` and `openssl smime` write it for a dm-verity root hash, verified against the
//! node's image certificate: one SignerInfo by issuer and serial number, SHA-256, RSA PKCS#1 v1.5.
//! Any other shape is refused, even one the firmware or the kernel would accept.

use sha2::Digest as _;

use crate::cert::{Fields, ImageCertificate, mentions_development};
use crate::der::{self, CONTEXT_0, CONTEXT_1, INTEGER, OCTET_STRING, OID, SEQUENCE, SET, Tlv};
use crate::{Refusal, Signed};

/// Most certificates a signature may carry: the signer's own, which must be the node's.
pub const MAX_CERTIFICATES: usize = 1;
/// Most signed attributes read (OpenSSL writes four).
pub const MAX_SIGNED_ATTRIBUTES: usize = 16;

/// id-signedData, 1.2.840.113549.1.7.2.
const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// id-data, 1.2.840.113549.1.7.1.
pub(crate) const DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
/// SPC_INDIRECT_DATA_OBJID, 1.3.6.1.4.1.311.2.1.4.
pub(crate) const SPC_INDIRECT_DATA: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
/// id-sha256, 2.16.840.1.101.3.4.2.1.
pub(crate) const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// rsaEncryption and sha256WithRSAEncryption, 1.2.840.113549.1.1.1 and .11.
const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// contentType and messageDigest attributes, 1.2.840.113549.1.9.3 and .4.
const CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// A parsed SignedData, not verified yet.
pub(crate) struct SignedData<'a> {
    which: Signed,
    content_type: &'a [u8],
    /// The content's value (the `[0] EXPLICIT` inner element), absent when detached.
    pub(crate) content: Option<Tlv<'a>>,
    certificates: Vec<Tlv<'a>>,
    issuer: &'a [u8],
    serial: &'a [u8],
    /// The `[0] IMPLICIT` SET OF Attribute, whole element.
    signed_attributes: Option<Tlv<'a>>,
    signature: &'a [u8],
}

impl<'a> SignedData<'a> {
    /// A ContentInfo holding a SignedData, filling `input` exactly.
    pub(crate) fn parse(input: &'a [u8], which: Signed) -> Result<Self, Refusal> {
        let m = Refusal::SignatureMalformed(which);
        let u = Refusal::SignatureUnsupported(which);
        let ci = der::only(input, SEQUENCE, m)?;
        let (oid, rest) = der::expect(ci, OID, m)?;
        if oid.content != SIGNED_DATA {
            return Err(u);
        }
        let sd = der::only(der::only(rest, CONTEXT_0, m)?, SEQUENCE, m)?;
        let (version, rest) = der::expect(sd, INTEGER, m)?;
        if version.content != [1] {
            return Err(u);
        }
        let (digests, rest) = der::expect(rest, SET, m)?;
        match der::elements(digests.content, 1, m, u)?.as_slice() {
            [alg] if alg.tag == SEQUENCE && der::is_algorithm(alg.content, SHA256) => {}
            _ => return Err(u),
        }
        let (encap, mut rest) = der::expect(rest, SEQUENCE, m)?;
        let (content_type, explicit) = der::expect(encap.content, OID, m)?;
        let content = match explicit {
            [] => None,
            _ => Some(
                der::read(der::only(explicit, CONTEXT_0, m)?, m).and_then(|r| match r {
                    (inner, []) => Ok(inner),
                    _ => Err(m),
                })?,
            ),
        };
        let mut certificates = Vec::new();
        let (mut next, mut after) = der::read(rest, m)?;
        if next.tag == CONTEXT_0 {
            certificates = der::elements(
                next.content,
                MAX_CERTIFICATES,
                m,
                Refusal::SignatureCertificates(which),
            )?;
            if certificates.iter().any(|c| c.tag != SEQUENCE) {
                return Err(u); // other CertificateChoices
            }
            rest = after;
            (next, after) = der::read(rest, m)?;
        }
        if next.tag == CONTEXT_1 {
            return Err(u); // CRLs
        }
        if next.tag != SET || !after.is_empty() {
            return Err(m);
        }
        let signer_info = match der::elements(next.content, 1, m, u)?.as_slice() {
            [si] if si.tag == SEQUENCE => si.content,
            _ => return Err(m),
        };
        let (version, rest) = der::expect(signer_info, INTEGER, m)?;
        if version.content != [1] {
            return Err(u); // version 3 names its signer by subject key identifier
        }
        let (sid, rest) = der::expect(rest, SEQUENCE, m)?;
        let (issuer, serial) = der::expect(sid.content, SEQUENCE, m)?;
        let serial = der::only(serial, INTEGER, m)?;
        let (digest_alg, rest) = der::expect(rest, SEQUENCE, m)?;
        if !der::is_algorithm(digest_alg.content, SHA256) {
            return Err(u);
        }
        let (mut next, mut rest) = der::read(rest, m)?;
        let mut signed_attributes = None;
        if next.tag == CONTEXT_0 {
            signed_attributes = Some(next);
            (next, rest) = der::read(rest, m)?;
        }
        if next.tag != SEQUENCE
            || !(der::is_algorithm(next.content, RSA)
                || der::is_algorithm(next.content, SHA256_RSA))
        {
            return Err(u);
        }
        let signature = match der::expect(rest, OCTET_STRING, m)? {
            (sig, []) => sig.content,
            _ => return Err(u), // unsigned attributes
        };
        Ok(Self {
            which,
            content_type: content_type.content,
            content,
            certificates,
            issuer: issuer.raw,
            serial,
            signed_attributes,
            signature,
        })
    }

    /// The content type must be `content_type`; for Authenticode the content is not detached,
    /// for a verity signature it is.
    pub(crate) fn expect_content(
        &self,
        content_type: &[u8],
        detached: bool,
    ) -> Result<(), Refusal> {
        if self.content_type != content_type || self.content.is_none() == !detached {
            return Err(Refusal::SignatureUnsupported(self.which));
        }
        Ok(())
    }

    /// Checks that `trusted` signed `message`: a development signer on a release node is refused
    /// first, then any signer or certificate that is not `trusted` itself, then the signed
    /// attributes (if `require_attributes`, they must be there) and the RSA signature.
    pub(crate) fn verify(
        &self,
        trusted: &ImageCertificate,
        message: &[u8],
        require_attributes: bool,
        certificate_required: bool,
    ) -> Result<(), Refusal> {
        let which = self.which;
        let m = Refusal::SignatureMalformed(which);
        if !trusted.development {
            let mut development = mentions_development(self.issuer, m)?;
            for c in &self.certificates {
                development |= mentions_development(Fields::parse(c.raw, m)?.subject, m)?;
            }
            if development {
                return Err(Refusal::DevelopmentSigner(which));
            }
        }
        let untrusted = Refusal::UntrustedSigner(which);
        match self.certificates.as_slice() {
            [] if !certificate_required => {}
            [c] if c.raw == trusted.der => {}
            [] => return Err(Refusal::SignatureCertificates(which)),
            _ => return Err(untrusted),
        }
        if self.issuer != trusted.issuer || self.serial != trusted.serial {
            return Err(untrusted);
        }
        let digest: [u8; 32] = sha2::Sha256::digest(message).into();
        let signed: [u8; 32] = match self.signed_attributes {
            Some(attrs) => {
                self.check_attributes(attrs.content, &digest)?;
                // The signature covers the DER of the SET OF, not of the [0] IMPLICIT tag.
                let mut h = sha2::Sha256::new();
                h.update([SET]);
                h.update(&attrs.raw[1..]);
                h.finalize().into()
            }
            None if require_attributes => return Err(Refusal::SignatureUnsupported(which)),
            None => digest,
        };
        trusted
            .key
            .pkcs1v15_verify_prehash::<sha2::Sha256>(&signed, self.signature)
            .map_err(|_| Refusal::SignatureInvalid(which))
    }

    /// Exactly one contentType, equal to the SignedData's, and one messageDigest, equal to
    /// `digest`; other attributes are signed and otherwise ignored.
    fn check_attributes(&self, attrs: &[u8], digest: &[u8; 32]) -> Result<(), Refusal> {
        let which = self.which;
        let m = Refusal::SignatureMalformed(which);
        let mut content_type = None;
        let mut message_digest = None;
        for attr in der::elements(
            attrs,
            MAX_SIGNED_ATTRIBUTES,
            m,
            Refusal::SignatureUnsupported(which),
        )? {
            if attr.tag != SEQUENCE {
                return Err(m);
            }
            let (oid, values) = der::expect(attr.content, OID, m)?;
            let values = der::only(values, SET, m)?;
            let slot = match oid.content {
                CONTENT_TYPE => &mut content_type,
                MESSAGE_DIGEST => &mut message_digest,
                _ => continue,
            };
            let value = match der::elements(values, 1, m, m)?.as_slice() {
                [v] => *v,
                _ => return Err(m),
            };
            if slot.replace(value).is_some() {
                return Err(m);
            }
        }
        match content_type {
            Some(t) if t.tag == OID && t.content == self.content_type => {}
            _ => return Err(m),
        }
        match message_digest {
            Some(d) if d.tag == OCTET_STRING && d.content == digest => Ok(()),
            Some(d) if d.tag == OCTET_STRING => Err(Refusal::SignedDigestMismatch(which)),
            _ => Err(m),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::der::tlv;

    const DIGEST: [u8; 32] = [7; 32];

    fn signed_data() -> SignedData<'static> {
        SignedData {
            which: Signed::VeritySig,
            content_type: DATA,
            content: None,
            certificates: Vec::new(),
            issuer: &[],
            serial: &[],
            signed_attributes: None,
            signature: &[],
        }
    }

    fn attr(oid: &[u8], values: &[Vec<u8>]) -> Vec<u8> {
        tlv(
            SEQUENCE,
            &[tlv(OID, oid), tlv(SET, &values.concat())].concat(),
        )
    }

    fn content_type(oid: &[u8]) -> Vec<u8> {
        attr(CONTENT_TYPE, &[tlv(OID, oid)])
    }

    fn digest(d: &[u8]) -> Vec<u8> {
        attr(MESSAGE_DIGEST, &[tlv(OCTET_STRING, d)])
    }

    fn check(attrs: &[Vec<u8>]) -> Result<(), Refusal> {
        signed_data().check_attributes(&attrs.concat(), &DIGEST)
    }

    #[test]
    fn one_content_type_and_one_digest() {
        let m = Refusal::SignatureMalformed(Signed::VeritySig);
        let signing_time = attr(
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05],
            &[tlv(0x17, b"261201000000Z")],
        );
        assert_eq!(
            check(&[content_type(DATA), signing_time.clone(), digest(&DIGEST)]),
            Ok(())
        );
        for (attrs, want) in [
            (vec![digest(&DIGEST)], m),
            (vec![content_type(DATA)], m),
            (vec![content_type(SPC_INDIRECT_DATA), digest(&DIGEST)], m),
            (
                vec![content_type(DATA), content_type(DATA), digest(&DIGEST)],
                m,
            ),
            (
                vec![content_type(DATA), digest(&DIGEST), digest(&DIGEST)],
                m,
            ),
            (
                vec![content_type(DATA), digest(&[8; 32])],
                Refusal::SignedDigestMismatch(Signed::VeritySig),
            ),
            (
                vec![
                    content_type(DATA),
                    attr(
                        MESSAGE_DIGEST,
                        &[tlv(OCTET_STRING, &DIGEST), tlv(OCTET_STRING, &DIGEST)],
                    ),
                ],
                m,
            ),
            (
                vec![
                    content_type(DATA),
                    attr(MESSAGE_DIGEST, &[tlv(OID, &DIGEST)]),
                ],
                m,
            ),
            (vec![content_type(DATA), attr(MESSAGE_DIGEST, &[])], m),
            (vec![content_type(DATA), tlv(SET, &[]), digest(&DIGEST)], m),
        ] {
            assert_eq!(check(&attrs), Err(want), "{attrs:02x?}");
        }
    }

    #[test]
    fn signed_attributes_are_bounded() {
        let other = attr(&[0x2A, 0x03], &[tlv(OID, &[0x2A])]);
        let mut attrs = vec![content_type(DATA), digest(&DIGEST)];
        attrs.resize(MAX_SIGNED_ATTRIBUTES, other.clone());
        assert_eq!(check(&attrs), Ok(()));
        attrs.push(other);
        assert_eq!(
            check(&attrs),
            Err(Refusal::SignatureUnsupported(Signed::VeritySig))
        );
    }
}
