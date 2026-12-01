//! UEFI variable formats (UEFI 2.10 §8.2 and §32.4): `EFI_SIGNATURE_LIST`s, the payload of a
//! time-based authenticated write (`.auth`), and the `UEFI_VARIABLE_DATA` the firmware measures.
//! Parsing only: no signature is checked.

use crate::read::Reader;
use crate::{Error, Guid, Result};

/// Largest variable or `.auth` file accepted: 1 MiB. The vendor dbx is about 30 KiB today and
/// grows with each revocation; firmware variable stores are typically 64–256 KiB in all, so no
/// real variable reaches this, and it still bounds what one parse holds in memory.
pub const MAX_VARIABLE_SIZE: usize = 1 << 20;
/// Longest variable name accepted, in UTF-16 code units (Secure Boot names are 2 to 10).
pub const MAX_NAME_LEN: usize = 1024;

/// `EFI_GLOBAL_VARIABLE`: PK, KEK, SecureBoot.
pub const EFI_GLOBAL_VARIABLE: Guid = uuid::uuid!("8be4df61-93ca-11d2-aa0d-00e098032b8c");
/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: db, dbx.
pub const EFI_IMAGE_SECURITY_DATABASE: Guid = uuid::uuid!("d719b2cb-3d3a-4596-a3bc-dad00e67656f");

const EFI_CERT_X509: Guid = uuid::uuid!("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");
const EFI_CERT_SHA256: Guid = uuid::uuid!("c1c41626-504c-4092-aca9-41f936934328");
const EFI_CERT_X509_SHA256: Guid = uuid::uuid!("3bd2a492-96c0-4079-b420-fcf98ef103ed");
const EFI_CERT_X509_SHA384: Guid = uuid::uuid!("7076876e-80c2-4ee6-aad2-28b349a6865b");
const EFI_CERT_X509_SHA512: Guid = uuid::uuid!("446dbf63-2502-4cda-bcfa-2465d2b0fe9d");
const EFI_CERT_TYPE_PKCS7: Guid = uuid::uuid!("4aafd29d-68df-49ee-8aa9-347d375665a7");

const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

/// The type of the entries of a signature list. Types this crate does not use are kept opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureType {
    /// A DER certificate.
    X509,
    /// The SHA-256 of an image.
    Sha256,
    /// The SHA-256 of a certificate's TBSCertificate, then a revocation time.
    X509Sha256,
    /// As `X509Sha256`, with SHA-384.
    X509Sha384,
    /// As `X509Sha256`, with SHA-512.
    X509Sha512,
    Other(Guid),
}

impl SignatureType {
    fn from_guid(g: Guid) -> Self {
        match g {
            EFI_CERT_X509 => Self::X509,
            EFI_CERT_SHA256 => Self::Sha256,
            EFI_CERT_X509_SHA256 => Self::X509Sha256,
            EFI_CERT_X509_SHA384 => Self::X509Sha384,
            EFI_CERT_X509_SHA512 => Self::X509Sha512,
            other => Self::Other(other),
        }
    }

    /// The entry data size the type requires (after the owner GUID), if it is fixed.
    fn data_size(self) -> Option<usize> {
        match self {
            Self::Sha256 => Some(32),
            Self::X509Sha256 => Some(32 + 16),
            Self::X509Sha384 => Some(48 + 16),
            Self::X509Sha512 => Some(64 + 16),
            Self::X509 | Self::Other(_) => None,
        }
    }
}

/// One `EFI_SIGNATURE_DATA`: the owner GUID and the entry (a certificate, a hash, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureData {
    pub owner: Guid,
    pub data: Vec<u8>,
}

/// One `EFI_SIGNATURE_LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureList {
    pub signature_type: SignatureType,
    pub header: Vec<u8>,
    pub entries: Vec<SignatureData>,
}

/// Parses a variable's contents (PK, KEK, db, dbx: no attribute bytes) as signature lists.
/// Empty contents (an empty or absent variable) are no lists; a list may have no entries.
pub fn parse_esl(input: &[u8]) -> Result<Vec<SignatureList>> {
    const WHAT: &str = "signature list";
    if input.len() > MAX_VARIABLE_SIZE {
        return Err(Error::TooLarge(WHAT));
    }
    let mut r = Reader::new(input, WHAT);
    let mut lists = Vec::new();
    while !r.is_empty() {
        let signature_type = SignatureType::from_guid(r.guid()?);
        let list_size = r.u32()? as usize;
        let header_size = r.u32()? as usize;
        let entry_size = r.u32()? as usize;
        let body = list_size
            .checked_sub(28)
            .and_then(|n| n.checked_sub(header_size))
            .ok_or(Error::Malformed(WHAT))?;
        let header = r.take(header_size)?.to_vec();
        let mut b = Reader::new(r.take(body)?, WHAT);
        if signature_type == SignatureType::X509 && !header.is_empty() {
            return Err(Error::Malformed(WHAT));
        }
        // A list without entries is valid, whatever its entry size says.
        let mut entries = Vec::new();
        if body > 0 {
            let data_size = entry_size.checked_sub(16).ok_or(Error::Malformed(WHAT))?;
            let fixed = signature_type.data_size();
            if data_size == 0 || body % entry_size != 0 || fixed.is_some_and(|n| n != data_size) {
                return Err(Error::Malformed(WHAT));
            }
            while !b.is_empty() {
                let owner = b.guid()?;
                let data = b.take(data_size)?.to_vec();
                entries.push(SignatureData { owner, data });
            }
        }
        lists.push(SignatureList {
            signature_type,
            header,
            entries,
        });
    }
    Ok(lists)
}

/// Splits a file read from efivarfs (`/sys/firmware/efi/efivars/NAME-GUID`) into the variable's
/// attributes (the first 4 bytes, little-endian) and its contents. Every function of this crate
/// takes contents only: pass it the second part.
pub fn strip_efivarfs_attributes(file: &[u8]) -> Result<(u32, &[u8])> {
    let (attributes, contents) = file
        .split_first_chunk::<4>()
        .ok_or(Error::Truncated("efivarfs file"))?;
    Ok((u32::from_le_bytes(*attributes), contents))
}

/// `EFI_TIME`, as written in an authenticated variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfiTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    pub time_zone: i16,
    pub daylight: u8,
}

/// A time-based authenticated variable write (`EFI_VARIABLE_AUTHENTICATION_2` and the data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVar<'a> {
    pub timestamp: EfiTime,
    /// The new contents (or, written with the append attribute, the contents to append).
    pub payload: &'a [u8],
}

/// Splits an `.auth` file (as `sign-efi-sig-list` writes it) into its timestamp and payload. The
/// signature must be a PKCS#7 `WIN_CERTIFICATE_UEFI_GUID`; it is skipped, not verified.
pub fn auth_payload(input: &[u8]) -> Result<AuthVar<'_>> {
    const WHAT: &str = "authenticated variable";
    if input.len() > MAX_VARIABLE_SIZE {
        return Err(Error::TooLarge(WHAT));
    }
    let mut r = Reader::new(input, WHAT);
    let year = r.u16()?;
    let [month, day, hour, minute, second, _pad1] = r.array()?;
    let nanosecond = r.u32()?;
    let time_zone = i16::from_le_bytes(r.array()?);
    let [daylight, _pad2] = r.array()?;
    let timestamp = EfiTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
        time_zone,
        daylight,
    };
    let length = r.u32()? as usize;
    let revision = r.u16()?;
    let cert_type = r.u16()?;
    let guid = r.guid()?;
    if revision != WIN_CERT_REVISION_2_0
        || cert_type != WIN_CERT_TYPE_EFI_GUID
        || guid != EFI_CERT_TYPE_PKCS7
    {
        return Err(Error::Unsupported(WHAT));
    }
    // dwLength covers the WIN_CERTIFICATE header (8 bytes), the GUID (16) and the signature.
    let signature = length.checked_sub(24).ok_or(Error::Malformed(WHAT))?;
    r.take(signature)?;
    Ok(AuthVar {
        timestamp,
        payload: r.rest(),
    })
}

/// A parsed `UEFI_VARIABLE_DATA` (TCG PC Client PFP §10.4.2): what the firmware logs for a
/// variable event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableData<'a> {
    pub guid: Guid,
    pub name: String,
    pub data: &'a [u8],
}

/// Parses a `UEFI_VARIABLE_DATA`; its lengths must account for every byte.
pub fn parse_variable_data(input: &[u8]) -> Result<VariableData<'_>> {
    const WHAT: &str = "UEFI_VARIABLE_DATA";
    let mut r = Reader::new(input, WHAT);
    let guid = r.guid()?;
    let name_len = r.u64()?;
    let data_len = r.u64()?;
    if name_len > MAX_NAME_LEN as u64 {
        return Err(Error::TooLarge(WHAT));
    }
    let units = r
        .take_len(name_len * 2)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c));
    let name = char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Malformed(WHAT))?;
    let data = r.take_len(data_len)?;
    if !r.is_empty() {
        return Err(Error::Malformed(WHAT));
    }
    Ok(VariableData { guid, name, data })
}

/// The `UEFI_VARIABLE_DATA` the firmware would log for a variable with these contents.
pub fn variable_data(guid: Guid, name: &str, data: &[u8]) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let mut out = Vec::with_capacity(32 + 2 * name.len() + data.len());
    out.extend_from_slice(&guid.to_bytes_le());
    out.extend_from_slice(&(name.len() as u64).to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    for unit in name {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn esl(t: Guid, header: &[u8], entries: &[(Guid, &[u8])]) -> Vec<u8> {
        let entry_size = 16 + entries.first().map_or(0, |e| e.1.len());
        let mut out = t.to_bytes_le().to_vec();
        out.extend_from_slice(
            &((28 + header.len() + entries.len() * entry_size) as u32).to_le_bytes(),
        );
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry_size as u32).to_le_bytes());
        out.extend_from_slice(header);
        for (owner, data) in entries {
            out.extend_from_slice(&owner.to_bytes_le());
            out.extend_from_slice(data);
        }
        out
    }

    const OWNER: Guid = uuid::uuid!("7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90");

    #[test]
    fn parses_lists_of_each_type() {
        let mut bytes = esl(
            EFI_CERT_SHA256,
            &[],
            &[(OWNER, &[1; 32]), (OWNER, &[2; 32])],
        );
        bytes.extend(esl(EFI_CERT_X509, &[], &[(OWNER, b"not really DER")]));
        bytes.extend(esl(EFI_CERT_X509_SHA256, &[], &[(OWNER, &[3; 48])]));
        let other = uuid::uuid!("00000000-0000-0000-0000-000000000001");
        bytes.extend(esl(other, &[9, 9], &[(OWNER, &[4; 5])]));
        let lists = parse_esl(&bytes).unwrap();
        let types: Vec<_> = lists.iter().map(|l| l.signature_type).collect();
        assert_eq!(
            types,
            [
                SignatureType::Sha256,
                SignatureType::X509,
                SignatureType::X509Sha256,
                SignatureType::Other(other)
            ]
        );
        assert_eq!(lists[0].entries.len(), 2);
        assert_eq!(
            lists[0].entries[1],
            SignatureData {
                owner: OWNER,
                data: vec![2; 32]
            }
        );
        assert_eq!(lists[1].entries[0].data, b"not really DER");
        assert_eq!(lists[3].header, [9, 9]);
        assert_eq!(parse_esl(&[]).unwrap(), []);
    }

    #[test]
    fn refuses_inconsistent_sizes() {
        let good = esl(EFI_CERT_SHA256, &[], &[(OWNER, &[1; 32])]);
        let set = |at: usize, v: u32| {
            let mut b = good.clone();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            b
        };
        for (bad, why) in [
            (set(16, u32::MAX), "list size past the end"),
            (set(16, 27), "list size below the header"),
            (set(20, u32::MAX), "header size past the list"),
            (set(24, 0), "entry size 0"),
            (set(24, 16), "entry without data"),
            (set(24, 47), "list not a multiple of the entry size"),
            (good[..good.len() - 1].to_vec(), "truncated"),
        ] {
            assert!(parse_esl(&bad).is_err(), "{why}");
        }
        // A SHA-256 entry of the wrong size.
        assert!(parse_esl(&esl(EFI_CERT_SHA256, &[], &[(OWNER, &[1; 31])])).is_err());
        // An X.509 list with a header.
        assert!(parse_esl(&esl(EFI_CERT_X509, &[1], &[(OWNER, &[1; 31])])).is_err());
    }

    #[test]
    fn an_empty_variable_and_a_list_without_entries_parse() {
        assert_eq!(parse_esl(&[]).unwrap(), []);
        for entry_size in [0u32, 48, 1000] {
            let mut empty = EFI_CERT_SHA256.to_bytes_le().to_vec();
            empty.extend_from_slice(&28u32.to_le_bytes());
            empty.extend_from_slice(&0u32.to_le_bytes());
            empty.extend_from_slice(&entry_size.to_le_bytes());
            let mut bytes = empty.clone();
            bytes.extend(esl(EFI_CERT_X509, &[], &[(OWNER, b"cert")]));
            bytes.extend(empty);
            let lists = parse_esl(&bytes).unwrap();
            let entries: Vec<_> = lists.iter().map(|l| l.entries.len()).collect();
            assert_eq!(entries, [0, 1, 0], "entry size {entry_size}");
            assert_eq!(lists[0].signature_type, SignatureType::Sha256);
        }
    }

    #[test]
    fn efivarfs_attributes_are_split_off() {
        let file = [0x27, 0, 0, 0, 1, 2, 3];
        assert_eq!(
            strip_efivarfs_attributes(&file),
            Ok((0x27, &[1u8, 2, 3][..]))
        );
        assert_eq!(strip_efivarfs_attributes(&file[..4]), Ok((0x27, &[][..])));
        assert!(strip_efivarfs_attributes(&file[..3]).is_err());
    }

    #[test]
    fn inputs_over_the_size_limit_are_refused() {
        let big = vec![0; MAX_VARIABLE_SIZE + 1];
        assert_eq!(parse_esl(&big), Err(Error::TooLarge("signature list")));
        assert_eq!(
            auth_payload(&big),
            Err(Error::TooLarge("authenticated variable"))
        );
    }

    fn auth(length: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&2026u16.to_le_bytes());
        out.extend_from_slice(&[11, 30, 12, 34, 56, 0]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0i16.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
        out.extend_from_slice(&WIN_CERT_TYPE_EFI_GUID.to_le_bytes());
        out.extend_from_slice(&EFI_CERT_TYPE_PKCS7.to_bytes_le());
        out.extend_from_slice(&[0x30; 10]); // the "signature"
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn auth_payload_skips_the_signature() {
        let a = auth(24 + 10, b"payload");
        let v = auth_payload(&a).unwrap();
        assert_eq!(v.payload, b"payload");
        assert_eq!(
            (v.timestamp.year, v.timestamp.month, v.timestamp.second),
            (2026, 11, 56)
        );
        assert_eq!(auth_payload(&auth(24 + 10, b"")).unwrap().payload, b"");
        assert_eq!(
            auth_payload(&auth(u32::MAX, b"x")),
            Err(Error::Truncated("authenticated variable"))
        );
        assert_eq!(
            auth_payload(&auth(23, b"x")),
            Err(Error::Malformed("authenticated variable"))
        );
        let mut wrong = a.clone();
        wrong[20] = 0x01; // revision 0x0201
        assert_eq!(
            auth_payload(&wrong),
            Err(Error::Unsupported("authenticated variable"))
        );
        let mut wrong = a;
        wrong[24] ^= 1; // another certificate type GUID
        assert_eq!(
            auth_payload(&wrong),
            Err(Error::Unsupported("authenticated variable"))
        );
    }

    #[test]
    fn variable_data_round_trip_and_strict_lengths() {
        let v = variable_data(EFI_IMAGE_SECURITY_DATABASE, "db", &[1, 2, 3]);
        assert_eq!(v.len(), 32 + 4 + 3);
        let p = parse_variable_data(&v).unwrap();
        assert_eq!(
            (p.guid, p.name.as_str(), p.data),
            (EFI_IMAGE_SECURITY_DATABASE, "db", &[1u8, 2, 3][..])
        );
        let mut extra = v.clone();
        extra.push(0);
        assert!(parse_variable_data(&extra).is_err());
        assert!(parse_variable_data(&v[..v.len() - 1]).is_err());
        let mut huge = v.clone();
        huge[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse_variable_data(&huge).is_err());
        let mut huge = v;
        huge[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse_variable_data(&huge).is_err());
    }
}
