//! Just enough DER to walk certificates and PKCS#7 SignedData: one tag-length-value at a time,
//! definite lengths in their shortest form only, every length checked against the input. The same
//! rules as `torngat-boottrust`'s reader; each caller says which [`Refusal`] a fault is.

use crate::Refusal;

/// One DER element: its tag byte, its content, and the whole element (tag and length included).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) raw: &'a [u8],
}

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const OID: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
/// `[0]` and `[1]`, constructed.
pub(crate) const CONTEXT_0: u8 = 0xA0;
pub(crate) const CONTEXT_1: u8 = 0xA1;

/// Reads the element at the start of `input`; returns it and what follows.
pub(crate) fn read(input: &[u8], fault: Refusal) -> Result<(Tlv<'_>, &[u8]), Refusal> {
    let (&tag, rest) = input.split_first().ok_or(fault)?;
    if tag & 0x1F == 0x1F {
        return Err(fault); // high tag numbers: none of our structures use them
    }
    let (&first, mut rest) = rest.split_first().ok_or(fault)?;
    let len = match first {
        0..=0x7F => usize::from(first),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7F);
            let (bytes, tail) = rest.split_at_checked(n).ok_or(fault)?;
            rest = tail;
            let len = bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if bytes.first() == Some(&0) || len < 0x80 {
                return Err(fault); // not the shortest form
            }
            len
        }
        _ => return Err(fault), // indefinite, or longer than 4 bytes
    };
    let (content, rest) = rest.split_at_checked(len).ok_or(fault)?;
    let raw = &input[..input.len() - rest.len()];
    Ok((Tlv { tag, content, raw }, rest))
}

/// Reads an element that must have tag `tag`.
pub(crate) fn expect(input: &[u8], tag: u8, fault: Refusal) -> Result<(Tlv<'_>, &[u8]), Refusal> {
    match read(input, fault)? {
        (tlv, rest) if tlv.tag == tag => Ok((tlv, rest)),
        _ => Err(fault),
    }
}

/// The content of an element that must have tag `tag` and fill `input` exactly.
pub(crate) fn only(input: &[u8], tag: u8, fault: Refusal) -> Result<&[u8], Refusal> {
    match expect(input, tag, fault)? {
        (tlv, []) => Ok(tlv.content),
        _ => Err(fault),
    }
}

/// Every element of `input` (the content of a SEQUENCE or SET), at most `max` of them; one more
/// is `too_many`.
pub(crate) fn elements(
    mut input: &[u8],
    max: usize,
    fault: Refusal,
    too_many: Refusal,
) -> Result<Vec<Tlv<'_>>, Refusal> {
    let mut out = Vec::new();
    while !input.is_empty() {
        if out.len() == max {
            return Err(too_many);
        }
        let (tlv, rest) = read(input, fault)?;
        out.push(tlv);
        input = rest;
    }
    Ok(out)
}

/// An AlgorithmIdentifier that is `oid` with absent or NULL parameters (both encodings are in
/// use: OpenSSL's PKCS7 writes NULL, its CMS leaves them out).
pub(crate) fn is_algorithm(alg: &[u8], oid: &[u8]) -> bool {
    let Ok((id, params)) = expect(alg, OID, Refusal::SignatureMalformed(crate::Signed::Uki)) else {
        return false;
    };
    id.content == oid && (params.is_empty() || params == [NULL, 0])
}

/// A DER element (tests build structures with it).
#[cfg(test)]
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let len = match n {
        0..=0x7F => vec![n as u8],
        0x80..=0xFF => vec![0x81, n as u8],
        0x100..=0xFFFF => vec![0x82, (n >> 8) as u8, n as u8],
        _ => vec![0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8],
    };
    [&[tag][..], &len, content].concat()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const F: Refusal = Refusal::CertificateMalformed;

    #[test]
    fn reads_short_and_long_lengths() {
        let (t, rest) = read(&[0x30, 0x02, 1, 2, 9], F).unwrap();
        assert_eq!(
            (t.tag, t.content, t.raw, rest),
            (0x30, &[1u8, 2][..], &[0x30u8, 2, 1, 2][..], &[9u8][..])
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend_from_slice(&[7; 0x80]);
        let (t, rest) = read(&long, F).unwrap();
        assert_eq!((t.content.len(), t.raw.len(), rest.len()), (0x80, 0x83, 0));
    }

    #[test]
    fn refuses_bad_lengths() {
        for bad in [
            &[][..],
            &[0x30],
            &[0x30, 0x03, 1, 2],                   // past the end
            &[0x30, 0x80, 0, 0],                   // indefinite
            &[0x30, 0x85, 1, 0, 0, 0, 0],          // 5 length bytes
            &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], // 4 GiB
            &[0x30, 0x81, 0x05, 1, 2, 3, 4, 5],    // long form for a short length
            &[0x30, 0x82, 0x00, 0x80],             // leading zero length byte
            &[0x1F, 0x01, 0x00],                   // high tag number
        ] {
            assert_eq!(read(bad, F).map(|_| ()), Err(F), "{bad:?}");
        }
    }

    #[test]
    fn elements_are_bounded() {
        let two = [0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        assert_eq!(elements(&two, 2, F, Refusal::UkiTooLarge).unwrap().len(), 2);
        assert_eq!(
            elements(&two, 1, F, Refusal::UkiTooLarge).map(|_| ()),
            Err(Refusal::UkiTooLarge)
        );
    }

    #[test]
    fn algorithm_parameters_absent_or_null() {
        let sha256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        let oid = [&[OID, 9][..], &sha256].concat();
        assert!(is_algorithm(&oid, &sha256));
        assert!(is_algorithm(&[&oid[..], &[NULL, 0]].concat(), &sha256));
        assert!(!is_algorithm(&[&oid[..], &[NULL, 1, 0]].concat(), &sha256));
        assert!(!is_algorithm(
            &[&oid[..], &[INTEGER, 1, 0]].concat(),
            &sha256
        ));
        assert!(!is_algorithm(&oid, &sha256[..8]));
    }
}
