//! A UKI as a PE32+ (x86-64) image: its sections, its Authenticode signature and the image digest
//! (PE/COFF specification §4.7, "Windows Authenticode Portable Executable Signature Format").
//!
//! Only the shape `ukify` and `sbsign` write is accepted, so that this parser, the firmware's
//! (EDK2: hash and signature), systemd-stub's (sections) and the loader's (sections in memory)
//! cannot read the file differently:
//! - the section data follows the headers without gap or overlap, in table order, so that the
//!   Authenticode "sorted sections" and "extra data" rules all hash the same bytes;
//! - one certificate table entry, right after the sections (at most 7 bytes of zero padding
//!   between, to its 8-byte alignment), to the end of the file: no trailing data;
//! - no COFF symbol table, no two sections with one name as systemd-stub compares names (up to
//!   the first NUL), no `.profile` section (a multi-profile UKI can carry another command line);
//! - no base relocations (the data directory is empty), so that the loader does not rewrite the
//!   sections;
//! - sections at increasing addresses in memory that do not overlap the headers, each other or
//!   the end of the image, so that what the loader puts in memory at a section is that section's
//!   file data.

use crate::{Refusal, Section, Signed};

/// Largest UKI accepted: three must fit the 512 MiB ESP (a UKI is about 90 MiB today).
pub const MAX_UKI_SIZE: usize = 160 << 20;
/// Most sections (a UKI has about 15).
pub const MAX_SECTIONS: usize = 32;
/// Largest certificate table entry (one signature with one RSA 3072 certificate is 2 KiB).
pub const MAX_SIGNATURE_SIZE: usize = 64 * 1024;

const MACHINE_X86_64: u16 = 0x8664;
const PE32_PLUS: u16 = 0x20B;
const SECURITY_DIRECTORY: usize = 4;
const BASE_RELOCATION_DIRECTORY: usize = 5;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// One section, as the table describes it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionHeader {
    /// The name up to its first NUL (systemd-stub's comparison), NUL-padded.
    name: [u8; 8],
    virtual_size: u32,
    raw_size: u32,
    raw_offset: u32,
}

/// No `Debug`: it would print the whole file.
pub(crate) struct Pe<'a> {
    image: &'a [u8],
    sections: Vec<SectionHeader>,
    /// The three byte ranges Authenticode hashes: up to the checksum, from after it up to the
    /// security directory entry, from after that up to the certificate table.
    hashed: [std::ops::Range<usize>; 3],
    /// The ContentInfo of the one signature.
    pub(crate) signature: &'a [u8],
}

fn bytes<const N: usize>(image: &[u8], at: usize) -> Result<[u8; N], Refusal> {
    at.checked_add(N)
        .and_then(|end| image.get(at..end))
        .and_then(|b| b.try_into().ok())
        .ok_or(Refusal::PeMalformed)
}

fn u16_at(image: &[u8], at: usize) -> Result<u16, Refusal> {
    bytes(image, at).map(u16::from_le_bytes)
}

fn u32_at(image: &[u8], at: usize) -> Result<usize, Refusal> {
    bytes(image, at).map(|b| u32::from_le_bytes(b) as usize)
}

impl<'a> Pe<'a> {
    pub(crate) fn parse(image: &'a [u8]) -> Result<Self, Refusal> {
        if image.len() > MAX_UKI_SIZE {
            return Err(Refusal::UkiTooLarge);
        }
        if image.get(..2) != Some(b"MZ") {
            return Err(Refusal::PeMalformed);
        }
        let pe = u32_at(image, 0x3C)?;
        if bytes::<4>(image, pe)? != *b"PE\0\0" {
            return Err(Refusal::PeMalformed);
        }
        let coff = pe + 4;
        if u16_at(image, coff)? != MACHINE_X86_64 {
            return Err(Refusal::PeNotX86_64);
        }
        let count = usize::from(u16_at(image, coff + 2)?);
        if !(1..=MAX_SECTIONS).contains(&count) {
            return Err(Refusal::PeSectionCount);
        }
        if u32_at(image, coff + 8)? != 0 || u32_at(image, coff + 12)? != 0 {
            return Err(Refusal::PeSymbolTable);
        }
        let optional_size = usize::from(u16_at(image, coff + 16)?);
        let opt = coff + 20;
        if u16_at(image, opt)? != PE32_PLUS {
            return Err(Refusal::PeNotX86_64);
        }
        let image_size = u32_at(image, opt + 56)?;
        let headers_size = u32_at(image, opt + 60)?;
        let checksum = opt + 64;
        let directories = u32_at(image, opt + 108)?;
        if directories <= SECURITY_DIRECTORY {
            return Err(Refusal::UkiUnsigned);
        }
        if directories > 16 || optional_size != 112 + 8 * directories {
            return Err(Refusal::PeMalformed);
        }
        // The loader would rewrite addresses in the sections of an image with relocations: what
        // is in memory would no longer be the file's data.
        if directories > BASE_RELOCATION_DIRECTORY
            && u32_at(image, opt + 112 + 8 * BASE_RELOCATION_DIRECTORY + 4)? != 0
        {
            return Err(Refusal::PeRelocations);
        }
        let security = opt + 112 + 8 * SECURITY_DIRECTORY;
        let table = opt + optional_size;
        if table + 40 * count > headers_size || headers_size > image.len() {
            return Err(Refusal::PeMalformed);
        }

        let mut sections = Vec::with_capacity(count);
        let mut file_end = headers_size; // where the next section's data must start
        let mut memory_end = headers_size; // the headers are loaded at the image's base
        for i in 0..count {
            let at = table + 40 * i;
            let raw_name = bytes::<8>(image, at)?;
            let len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            if raw_name[len..].iter().any(|&b| b != 0) {
                return Err(Refusal::PeMalformed);
            }
            let header = SectionHeader {
                name: raw_name,
                virtual_size: u32::from_le_bytes(bytes(image, at + 8)?),
                raw_size: u32::from_le_bytes(bytes(image, at + 16)?),
                raw_offset: u32::from_le_bytes(bytes(image, at + 20)?),
            };
            let address = u32_at(image, at + 12)?;
            if header.name == *b".profile" {
                return Err(Refusal::PeProfileSection);
            }
            if sections
                .iter()
                .any(|s: &SectionHeader| s.name == header.name)
            {
                return Err(Refusal::PeSectionNameTwice);
            }
            let raw_size = header.raw_size as usize;
            if raw_size > 0 {
                if header.raw_offset as usize != file_end {
                    return Err(Refusal::PeSectionsNotContiguous);
                }
                file_end = file_end.checked_add(raw_size).ok_or(Refusal::PeMalformed)?;
            }
            // What the loader fills: VirtualSize bytes, or the raw data when VirtualSize is 0.
            let footprint = match header.virtual_size as usize {
                0 => raw_size,
                n => n,
            };
            if address < memory_end {
                return Err(Refusal::PeSectionsOverlap);
            }
            memory_end = address
                .checked_add(footprint)
                .filter(|&end| end <= image_size)
                .ok_or(Refusal::PeSectionOutsideImage)?;
            sections.push(header);
        }

        let table_at = u32_at(image, security)?;
        let table_size = u32_at(image, security + 4)?;
        if table_size == 0 {
            return Err(Refusal::UkiUnsigned);
        }
        if table_size > MAX_SIGNATURE_SIZE {
            return Err(Refusal::SignatureTooLarge(Signed::Uki));
        }
        // The signature comes right after the sections, 8-byte aligned, and ends the file.
        let padding = image
            .get(file_end..table_at)
            .ok_or(Refusal::PeTrailingData)?;
        if table_at % 8 != 0
            || padding.len() >= 8
            || padding.iter().any(|&b| b != 0)
            || table_at.checked_add(table_size) != Some(image.len())
        {
            return Err(Refusal::PeTrailingData);
        }
        let entry = &image[table_at..];
        let length = u32_at(entry, 0)?;
        if length < 8 || length > entry.len() {
            return Err(Refusal::PeMalformed);
        }
        if u16_at(entry, 4)? != WIN_CERT_REVISION_2_0
            || u16_at(entry, 6)? != WIN_CERT_TYPE_PKCS_SIGNED_DATA
        {
            return Err(Refusal::SignatureUnsupported(Signed::Uki));
        }
        // Entries are 8-byte aligned and dwLength may leave the padding out; more is another one.
        match &entry[length..] {
            rest if rest.len() >= 8 => return Err(Refusal::UkiSignatureCount),
            rest if rest.iter().any(|&b| b != 0) => return Err(Refusal::PeTrailingData),
            _ => {}
        }
        Ok(Self {
            image,
            sections,
            hashed: [0..checksum, checksum + 4..security, security + 8..table_at],
            signature: &entry[8..length],
        })
    }

    /// The SHA-256 Authenticode digest of the image.
    pub(crate) fn digest(&self) -> [u8; 32] {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        for r in &self.hashed {
            h.update(&self.image[r.clone()]);
        }
        h.finalize().into()
    }

    /// A section's contents as systemd-stub reads them: its VirtualSize bytes, which must be
    /// there in the file (no zero fill).
    pub(crate) fn section(&self, which: Section) -> Result<&'a [u8], Refusal> {
        let header = self
            .sections
            .iter()
            .find(|s| s.name == which.name())
            .ok_or(Refusal::SectionMissing(which))?;
        if header.virtual_size == 0 || header.virtual_size > header.raw_size {
            return Err(Refusal::SectionSize(which));
        }
        let start = header.raw_offset as usize;
        start
            .checked_add(header.virtual_size as usize)
            .and_then(|end| self.image.get(start..end))
            .ok_or(Refusal::PeMalformed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UKI: &[u8] = include_bytes!("../tests/vectors-add-only/uki.efi");
    /// Section `i`'s header in the fixture (`make.py`: PE header at 0x80, 16 data directories).
    fn header(i: usize) -> usize {
        0x80 + 24 + 240 + 40 * i
    }

    #[test]
    fn sections_are_read_as_systemd_stub_reads_them() {
        let pe = Pe::parse(UKI).unwrap();
        let cmdline = pe.section(Section::Cmdline).unwrap();
        assert!(cmdline.starts_with(b"root=/dev/mapper/root ") && !cmdline.contains(&0));
        assert!(
            pe.section(Section::Osrel)
                .unwrap()
                .ends_with(b"IMAGE_VERSION=2026.2.0\n")
        );
        assert!(
            pe.section(Section::Pcrpkey)
                .unwrap()
                .starts_with(b"-----BEGIN PUBLIC KEY-----")
        );
        assert_eq!(pe.sections.len(), 6);
    }

    fn set32(f: &mut [u8], at: usize, v: usize) {
        f[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
    }

    #[test]
    fn a_base_relocation_directory_is_refused() {
        // The fixture's optional header is at 0x98; directory 5 is 112 + 40 bytes in, its size 4 on.
        let size = 0x98 + 112 + 8 * BASE_RELOCATION_DIRECTORY + 4;
        assert_eq!(&UKI[size - 4..size + 4], &[0; 8]);
        let mut f = UKI.to_vec();
        set32(&mut f, size, 8);
        assert_eq!(Pe::parse(&f).err(), Some(Refusal::PeRelocations));
        // Only its size says it is empty, as the loader reads it.
        let mut f = UKI.to_vec();
        set32(&mut f, size - 4, 0x1000);
        assert!(Pe::parse(&f).is_ok());
    }

    /// The fixture with its last section (`.linux`, which ends where the signature starts) grown
    /// by `grow` bytes of zeros and every size and offset moved with it, and the signature entry
    /// (without its padding) replaced by `entry`.
    fn grown(grow: usize, entry: &[u8]) -> Vec<u8> {
        let last = header(5);
        let table = u32::from_le_bytes(UKI[0x128..0x12C].try_into().unwrap()) as usize;
        let get = |f: &[u8], at: usize| u32::from_le_bytes(f[at..at + 4].try_into().unwrap());
        let mut f = UKI[..table].to_vec();
        f.resize(table + grow, 0);
        f.extend_from_slice(entry);
        // VirtualSize and SizeOfRawData of the section, SizeOfImage.
        for at in [last + 8, last + 16, 0x98 + 56] {
            let v = get(&f, at) as usize + grow;
            set32(&mut f, at, v);
        }
        set32(&mut f, 0x128, table + grow);
        set32(&mut f, 0x12C, entry.len());
        f
    }

    /// An entry (WIN_CERTIFICATE, PKCS#7) of `len` bytes, 8-aligned.
    fn entry(len: usize) -> Vec<u8> {
        let mut e = vec![0; len];
        e[..4].copy_from_slice(&(len as u32).to_le_bytes());
        e[4..8].copy_from_slice(&[0x00, 0x02, 0x02, 0x00]);
        e
    }

    #[test]
    fn a_signature_entry_at_the_size_limit_is_read() {
        let f = grown(0, &entry(MAX_SIGNATURE_SIZE));
        let pe = Pe::parse(&f).unwrap();
        assert_eq!(pe.signature.len(), MAX_SIGNATURE_SIZE - 8);
        let f = grown(0, &entry(MAX_SIGNATURE_SIZE + 8));
        assert_eq!(
            Pe::parse(&f).err(),
            Some(Refusal::SignatureTooLarge(Signed::Uki))
        );
    }

    #[test]
    fn a_uki_of_the_size_limit_is_read() {
        let e = entry(0x800);
        let base = grown(0, &e).len();
        assert_eq!(base % 8, 0);
        let f = grown(MAX_UKI_SIZE - base, &e);
        assert_eq!(f.len(), MAX_UKI_SIZE);
        assert!(Pe::parse(&f).is_ok());
        let f = grown(MAX_UKI_SIZE - base + 8, &e);
        assert_eq!(Pe::parse(&f).err(), Some(Refusal::UkiTooLarge));
    }

    #[test]
    fn a_section_must_be_there_whole() {
        let with = |at: usize, bytes: &[u8]| {
            let mut f = UKI.to_vec();
            f[at..at + bytes.len()].copy_from_slice(bytes);
            f
        };
        // .cmdline is section 2: VirtualSize 0, then one byte more than its raw data.
        let raw = u32::from_le_bytes(UKI[header(2) + 16..][..4].try_into().unwrap());
        for vs in [0, raw + 1] {
            let f = with(header(2) + 8, &vs.to_le_bytes());
            let pe = Pe::parse(&f).unwrap();
            assert_eq!(
                pe.section(Section::Cmdline),
                Err(Refusal::SectionSize(Section::Cmdline))
            );
        }
        // Exactly its raw size is fine.
        let f = with(header(2) + 8, &raw.to_le_bytes());
        assert_eq!(
            Pe::parse(&f)
                .unwrap()
                .section(Section::Cmdline)
                .unwrap()
                .len(),
            raw as usize
        );
        // .pcrpkey under another name, and .osrel with a name that only starts the same.
        let f = with(header(3), b".pcrkey\0");
        assert_eq!(
            Pe::parse(&f).unwrap().section(Section::Pcrpkey),
            Err(Refusal::SectionMissing(Section::Pcrpkey))
        );
        let f = with(header(1), b".osrelx\0");
        assert_eq!(
            Pe::parse(&f).unwrap().section(Section::Osrel),
            Err(Refusal::SectionMissing(Section::Osrel))
        );
    }
}
