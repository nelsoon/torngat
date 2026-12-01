//! Just enough DER to walk certificates, public keys and PKCS#7 SignedData: one
//! tag-length-value at a time, definite lengths only, every length checked against the input.

use crate::{Error, Result};

/// One DER element: its tag byte, its content, and the whole element (tag and length included).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) raw: &'a [u8],
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OID: u8 = 0x06;
/// `[0]`, constructed (explicit, or implicit over a constructed type).
pub(crate) const CONTEXT_0: u8 = 0xA0;

/// Reads the element at the start of `input`; returns it and what follows.
pub(crate) fn read<'a>(input: &'a [u8], what: &'static str) -> Result<(Tlv<'a>, &'a [u8])> {
    let (&tag, rest) = input.split_first().ok_or(Error::Truncated(what))?;
    if tag & 0x1F == 0x1F {
        return Err(Error::Unsupported(what)); // high tag numbers: none of our structures use them
    }
    let (&first, mut rest) = rest.split_first().ok_or(Error::Truncated(what))?;
    let len = match first {
        0..=0x7F => usize::from(first),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7F);
            if rest.len() < n {
                return Err(Error::Truncated(what));
            }
            let (bytes, tail) = rest.split_at(n);
            rest = tail;
            let len = bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if bytes.first() == Some(&0) || len < 0x80 {
                return Err(Error::Malformed(what)); // not the shortest form
            }
            len
        }
        _ => return Err(Error::Malformed(what)), // indefinite, or longer than 4 bytes
    };
    if rest.len() < len {
        return Err(Error::Truncated(what));
    }
    let (content, rest) = rest.split_at(len);
    let raw = &input[..input.len() - rest.len()];
    Ok((Tlv { tag, content, raw }, rest))
}

/// Reads an element that must have tag `tag`.
pub(crate) fn expect<'a>(
    input: &'a [u8],
    tag: u8,
    what: &'static str,
) -> Result<(Tlv<'a>, &'a [u8])> {
    let (tlv, rest) = read(input, what)?;
    if tlv.tag != tag {
        return Err(Error::Malformed(what));
    }
    Ok((tlv, rest))
}

/// The content of an element that must have tag `tag` and fill `input` exactly.
pub(crate) fn only<'a>(input: &'a [u8], tag: u8, what: &'static str) -> Result<&'a [u8]> {
    match expect(input, tag, what)? {
        (tlv, []) => Ok(tlv.content),
        _ => Err(Error::Malformed(what)),
    }
}

/// The magnitude of a non-negative INTEGER's content, without leading zero bytes.
pub(crate) fn unsigned<'a>(content: &'a [u8], what: &'static str) -> Result<&'a [u8]> {
    match content.first() {
        None => Err(Error::Malformed(what)),
        Some(b) if b & 0x80 != 0 => Err(Error::Malformed(what)), // negative
        Some(_) => {
            let skip = content.iter().take_while(|&&b| b == 0).count();
            Ok(&content[skip..])
        }
    }
}

/// The TBSCertificate of an X.509 certificate, as its whole DER element.
pub(crate) fn tbs_certificate(cert: &[u8]) -> Result<&[u8]> {
    let body = only(cert, SEQUENCE, "certificate")?;
    let (tbs, _) = expect(body, SEQUENCE, "certificate")?;
    Ok(tbs.raw)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        let (t, rest) = read(&[0x30, 0x02, 1, 2, 9], "t").unwrap();
        assert_eq!(
            (t.tag, t.content, t.raw, rest),
            (0x30, &[1u8, 2][..], &[0x30u8, 2, 1, 2][..], &[9u8][..])
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend_from_slice(&[7; 0x80]);
        let (t, rest) = read(&long, "t").unwrap();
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
            assert!(read(bad, "t").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unsigned_strips_leading_zeros_and_refuses_negatives() {
        assert_eq!(unsigned(&[0, 0, 0x80, 1], "t").unwrap(), &[0x80, 1]);
        assert!(unsigned(&[0x80], "t").is_err());
        assert!(unsigned(&[], "t").is_err());
    }
}
