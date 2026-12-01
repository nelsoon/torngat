//! A UKI as a PE32+ (x86-64) image: its sections, its Authenticode signature and the image digest
//! (PE/COFF specification §4.7, "Windows Authenticode Portable Executable Signature Format").
//!
//! Only the shape `ukify` and `sbsign` write is accepted, so that this parser, the firmware's
//! (EDK2: hash and signature), systemd-stub's (sections) and the loader's (sections in memory)
//! cannot read the file differently:
//! - the section data follows the headers without gap or overlap, in table order, so that the
//!   Authenticode "sorted sections" and "extra data" rules all hash the same bytes;
//! - one certificate table entry, right after the sections (at most 7 bytes of zero padding
//!   between, to its 8-byte alignment), to the end of the file: no trailing data. The entry's
//!   signature is one DER element, which may be followed inside `dwLength` by at most 7 bytes of
//!   zero padding (the image build's `sbsign` counts the padding to the 8-byte boundary in
//!   `dwLength`) and after `dwLength` by at most 7 more (other writers leave it out), so at most
//!   14 bytes, all zero, follow the signature; the signature handed on is the element alone;
//! - no COFF symbol table, no two sections with one name as systemd-stub compares names (up to
//!   the first NUL), no `.profile` section (a multi-profile UKI can carry another command line);
//! - base relocations only as the image build writes them: the directory is empty, or it lies in
//!   one section's file data and holds well-formed blocks of `ABSOLUTE` and `DIR64` entries
//!   (at most [`MAX_RELOCATION_ENTRIES`]), none of whose eight fixup bytes lies in a section this
//!   crate reads, in the headers (`0..SizeOfHeaders` in memory), in the relocation directory
//!   itself or at or past `SizeOfImage`, so that the loader rewrites neither what the checks
//!   read nor the headers and table they were read through, and nothing outside the image;
//! - sections at increasing addresses in memory that do not overlap the headers, each other or
//!   the end of the image, so that what the loader puts in memory at a section is that section's
//!   file data.

use crate::{Refusal, Section, Signed, der};

/// Largest UKI accepted: three must fit the 512 MiB ESP (a UKI is about 90 MiB today).
pub const MAX_UKI_SIZE: usize = 160 << 20;
/// Most sections (a UKI has about 15).
pub const MAX_SECTIONS: usize = 32;
/// Largest certificate table entry (one signature with one RSA 3072 certificate is 2 KiB).
pub const MAX_SIGNATURE_SIZE: usize = 64 * 1024;
/// Most base relocation entries (padding entries included): the image build's has 64, in one
/// block. Entries come in pairs (a block's size is a multiple of 4), so a table is over the limit
/// at two more.
pub const MAX_RELOCATION_ENTRIES: usize = 1 << 16;

const MACHINE_X86_64: u16 = 0x8664;
const PE32_PLUS: u16 = 0x20B;
const SECURITY_DIRECTORY: usize = 4;
const BASE_RELOCATION_DIRECTORY: usize = 5;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
const REL_BASED_ABSOLUTE: u16 = 0;
const REL_BASED_DIR64: u16 = 10;
const PAGE: usize = 4096;

/// One section, as the table describes it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionHeader {
    /// The name up to its first NUL (systemd-stub's comparison), NUL-padded.
    name: [u8; 8],
    /// RVA in memory.
    address: u32,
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
                address: u32::from_le_bytes(bytes(image, at + 12)?),
                virtual_size: u32::from_le_bytes(bytes(image, at + 8)?),
                raw_size: u32::from_le_bytes(bytes(image, at + 16)?),
                raw_offset: u32::from_le_bytes(bytes(image, at + 20)?),
            };
            let address = header.address as usize;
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

        // The loader rewrites the places the relocation entries name: none may be in a section
        // the checks read, in the headers or the table, or outside the image.
        if directories > BASE_RELOCATION_DIRECTORY {
            let at = opt + 112 + 8 * BASE_RELOCATION_DIRECTORY;
            let (rva, size) = (u32_at(image, at)?, u32_at(image, at + 4)?);
            // Only its size says it is empty, as the loader reads it.
            if size != 0 {
                let table = in_section(image, &sections, rva, size)
                    .ok_or(Refusal::PeRelocationsMalformed)?;
                let mut protected = read_ranges(&sections);
                // The headers, the table itself and everything from the end of the image on.
                protected.extend([0..headers_size, rva..rva + size, image_size..usize::MAX]);
                check_relocations(table, &protected)?;
            }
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
        // The entry's data is the one DER element, then the same kind of padding when dwLength
        // counts it (as on the image build's real files): 7 zero bytes at most. Padding after
        // dwLength and padding inside it can both be there, so up to 14 zero bytes follow the
        // signature, all of them zero and none a second element; the signature is the element.
        let malformed = Refusal::SignatureMalformed(Signed::Uki);
        let (signature, padding) = der::read(&entry[8..length], malformed)?;
        if padding.len() >= 8 || padding.iter().any(|&b| b != 0) {
            return Err(malformed);
        }
        Ok(Self {
            image,
            sections,
            hashed: [0..checksum, checksum + 4..security, security + 8..table_at],
            signature: signature.raw,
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

/// The bytes of `rva..rva + size` when they all lie in the file data of one section, mapped as
/// [`Pe::section`] reads a section (VirtualSize bytes, all in the file).
fn in_section<'a>(
    image: &'a [u8],
    sections: &[SectionHeader],
    rva: usize,
    size: usize,
) -> Option<&'a [u8]> {
    let end = rva.checked_add(size)?;
    sections.iter().find_map(|s| {
        let (start, len) = (s.address as usize, s.virtual_size as usize);
        let inside = len != 0 && len <= s.raw_size as usize && start <= rva && end <= start + len;
        let at = (s.raw_offset as usize).checked_add(rva.checked_sub(start)?)?;
        inside
            .then(|| image.get(at..at.checked_add(size)?))
            .flatten()
    })
}

/// The memory ranges (RVA) of the sections this crate reads, as large as the loader may fill.
fn read_ranges(sections: &[SectionHeader]) -> Vec<std::ops::Range<usize>> {
    sections
        .iter()
        .filter(|s| Section::ALL.iter().any(|w| w.name() == s.name))
        .map(|s| {
            let start = s.address as usize;
            start..start + s.virtual_size.max(s.raw_size) as usize
        })
        .collect()
}

/// A base relocation directory: blocks of a page RVA (a multiple of 4096), a block size (at least
/// 8, a multiple of 4, within the directory) and 16-bit entries (type in the top 4 bits, offset in
/// the page in the low 12), exactly filling `table`. Only `ABSOLUTE` (padding) and `DIR64`
/// entries are accepted, at most [`MAX_RELOCATION_ENTRIES`] of them, and no `DIR64` fixup's eight
/// bytes may overlap one of `protected` (memory ranges: the sections read, the headers, the table,
/// what is past the image).
fn check_relocations(table: &[u8], protected: &[std::ops::Range<usize>]) -> Result<(), Refusal> {
    let malformed = Refusal::PeRelocationsMalformed;
    let (mut rest, mut entries) = (table, 0usize);
    while !rest.is_empty() {
        let page = u32_at(rest, 0).map_err(|_| malformed)?;
        let size = u32_at(rest, 4).map_err(|_| malformed)?;
        if page % PAGE != 0 || size < 8 || size % 4 != 0 || size > rest.len() {
            return Err(malformed);
        }
        entries += (size - 8) / 2;
        if entries > MAX_RELOCATION_ENTRIES {
            return Err(malformed);
        }
        for &e in rest[8..size].as_chunks::<2>().0 {
            let e = u16::from_le_bytes(e);
            match e >> 12 {
                REL_BASED_ABSOLUTE => {}
                REL_BASED_DIR64 => {
                    let target = page + usize::from(e & 0x0FFF);
                    if protected
                        .iter()
                        .any(|r| target < r.end && r.start < target + 8)
                    {
                        return Err(Refusal::PeRelocationIntoReadSection);
                    }
                }
                _ => return Err(Refusal::PeRelocationType),
            }
        }
        rest = &rest[size..];
    }
    Ok(())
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
    fn an_empty_base_relocation_directory_is_accepted() {
        // The fixture's optional header is at 0x98; directory 5 is 112 + 40 bytes in, its size 4 on.
        let size = 0x98 + 112 + 8 * BASE_RELOCATION_DIRECTORY + 4;
        assert_eq!(&UKI[size - 4..size + 4], &[0; 8]);
        assert!(Pe::parse(UKI).is_ok());
        // Only its size says it is empty, as the loader reads it.
        let mut f = UKI.to_vec();
        set32(&mut f, size - 4, 0x1000);
        assert!(Pe::parse(&f).is_ok());
    }

    /// A UKI with a `.reloc` section (section 5) shaped like the image build's: directory 5 is
    /// that section, one block for the page of `.rodata` (section 1), 63 DIR64 fixups and one
    /// ABSOLUTE padding entry.
    const UKI_RELOC: &[u8] = include_bytes!("../tests/vectors-add-only/l2-uki.efi");

    #[test]
    fn the_image_builds_relocations_are_accepted() {
        let pe = Pe::parse(UKI_RELOC).unwrap();
        assert_eq!(pe.sections.len(), 15);
        let reloc = &pe.sections[5];
        assert_eq!(&reloc.name, b".reloc\0\0");
        assert_eq!((reloc.address, reloc.virtual_size), (0x6000, 0x88));
        let at = 0x98 + 112 + 8 * BASE_RELOCATION_DIRECTORY;
        assert_eq!(&UKI_RELOC[at..at + 8], &[0, 0x60, 0, 0, 0x88, 0, 0, 0]);
        // The three sections the checks read are still read.
        for which in Section::ALL {
            assert!(pe.section(which).is_ok());
        }
    }

    #[test]
    fn the_relocation_directory_must_lie_in_one_section() {
        let at = 0x98 + 112 + 8 * BASE_RELOCATION_DIRECTORY;
        let with = |rva: usize, size: usize| {
            let mut f = UKI_RELOC.to_vec();
            set32(&mut f, at, rva);
            set32(&mut f, at + 4, size);
            Pe::parse(&f).err()
        };
        // Exactly the section, and a part of it that is whole blocks: the block is 0x88 bytes.
        assert_eq!(with(0x6000, 0x88), None);
        let malformed = Some(Refusal::PeRelocationsMalformed);
        // One byte past VirtualSize, starting before, in the headers, nowhere, or in two sections.
        assert_eq!(with(0x6000, 0x89), malformed);
        assert_eq!(with(0x5FFF, 0x88), malformed);
        assert_eq!(with(0, 0x88), malformed);
        assert_eq!(with(0x6000, 0x1000), malformed);
        assert_eq!(with(0xFFFF_FFF8, 0x10), malformed);
        assert_eq!(with(0x7000_0000, 8), malformed);
        // Inside the section but not the block's own size: the block does not fill it.
        assert_eq!(with(0x6000, 0x84), malformed);
        assert_eq!(with(0x6000, 8), malformed);
        // In another section (here `.rodata`, whose bytes are not blocks).
        assert_eq!(with(0x2000, 0x88), malformed);
    }

    /// One block: `page`, then `entries`.
    fn block(page: u32, entries: &[u16]) -> Vec<u8> {
        let mut b = page.to_le_bytes().to_vec();
        b.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
        entries
            .iter()
            .for_each(|e| b.extend_from_slice(&e.to_le_bytes()));
        b
    }

    const DIR64: u16 = 10 << 12;

    #[test]
    fn each_relocation_block_rule_has_its_refusal() {
        let malformed = Err(Refusal::PeRelocationsMalformed);
        assert_eq!(check_relocations(&block(0x2000, &[DIR64, 0]), &[]), Ok(()));
        assert_eq!(check_relocations(&[], &[]), Ok(()));
        // A block with no entries: size 8.
        assert_eq!(check_relocations(&block(0x2000, &[]), &[]), Ok(()));
        for (what, table) in [
            ("page not a multiple of 4096", block(0x2001, &[0, 0])),
            ("page not a multiple of 4096", block(0x800, &[0, 0])),
            (
                "size under 8",
                [&0x2000u32.to_le_bytes()[..], &4u32.to_le_bytes()].concat(),
            ),
            ("size not a multiple of 4", {
                let mut b = block(0x2000, &[0, 0]);
                b[4] = 14;
                b
            }),
            ("size over the table", {
                let mut b = block(0x2000, &[0, 0]);
                b[4] = 16;
                b
            }),
            (
                "table ends inside a header",
                [block(0x2000, &[0, 0]), vec![0; 4]].concat(),
            ),
            (
                "a block of size 0",
                [block(0x2000, &[0, 0]), vec![0; 8]].concat(),
            ),
            ("odd entries", {
                let mut b = block(0x2000, &[0]);
                b.extend_from_slice(&[0, 0]);
                b
            }),
        ] {
            assert_eq!(check_relocations(&table, &[]), malformed, "{what}");
        }
    }

    #[test]
    fn only_absolute_and_dir64_entries_are_accepted() {
        for kind in 0..16u16 {
            let want = match kind {
                0 | 10 => Ok(()),
                _ => Err(Refusal::PeRelocationType),
            };
            assert_eq!(
                check_relocations(&block(0x2000, &[kind << 12 | 0x123, 0]), &[]),
                want,
                "type {kind}"
            );
        }
        // The first bad entry of the second block is found too.
        let table = [block(0x2000, &[DIR64, 0]), block(0x3000, &[0, 3 << 12])].concat();
        assert_eq!(
            check_relocations(&table, &[]),
            Err(Refusal::PeRelocationType)
        );
    }

    #[test]
    fn a_fixup_may_not_touch_a_section_that_is_read() {
        let read = [0x3000..0x3100, 0x5000..0x5001];
        let at = |offset: u16| check_relocations(&block(0x3000, &[DIR64 | offset, 0]), &read);
        let into = Err(Refusal::PeRelocationIntoReadSection);
        assert_eq!(at(0), into); // the first byte
        assert_eq!(at(0xF8), into); // the last 8 bytes
        assert_eq!(at(0xFD), into); // starting in its last byte
        assert_eq!(at(0x100), Ok(())); // right after it
        let before = |offset: u16| check_relocations(&block(0x2000, &[DIR64 | offset, 0]), &read);
        assert_eq!(before(0xFF8), Ok(())); // ending where it starts
        assert_eq!(before(0xFF9), into); // one byte into it
        // The one-byte section; an ABSOLUTE entry anywhere is padding and changes nothing.
        let one = |offset: u16| check_relocations(&block(0x5000, &[DIR64 | offset, 0]), &read);
        assert_eq!(one(0), into);
        assert_eq!(one(1), Ok(()));
        assert_eq!(
            check_relocations(&block(0x3000, &[0x0010, 0]), &read),
            Ok(())
        );
        // In a later block, too.
        let table = [block(0x1000, &[DIR64, 0]), block(0x3000, &[DIR64, 0])].concat();
        assert_eq!(check_relocations(&table, &read), into);
    }

    #[test]
    fn the_relocation_entries_are_bounded() {
        // Blocks of 1024 entries (a page holds at most 4096 offsets; 1024 is arbitrary).
        let blocks = |entries: usize| {
            let mut table = Vec::new();
            let mut left = entries;
            while left > 0 {
                let n = left.min(1024);
                table.extend(block(0x2000, &vec![DIR64; n]));
                left -= n;
            }
            table
        };
        assert_eq!(
            check_relocations(&blocks(MAX_RELOCATION_ENTRIES), &[]),
            Ok(())
        );
        // Entries come in pairs: two more is the smallest table over the limit.
        assert_eq!(
            check_relocations(&blocks(MAX_RELOCATION_ENTRIES + 2), &[]),
            Err(Refusal::PeRelocationsMalformed)
        );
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

    /// A DER SEQUENCE of `len` bytes in all (four of header, zeros inside; `len` is 0x84 or more).
    fn der_sequence(len: usize) -> Vec<u8> {
        let mut d = vec![0x30, 0x82];
        d.extend_from_slice(&((len - 4) as u16).to_be_bytes());
        d.resize(len, 0);
        d
    }

    /// An entry (WIN_CERTIFICATE, PKCS#7) of `len` bytes, whose data is one DER element.
    fn entry(len: usize) -> Vec<u8> {
        padded(len - 8, 0, 0)
    }

    /// An entry whose data is a DER element of `der` bytes and `inside` zero bytes, all counted in
    /// `dwLength`, then `after` zero bytes that are not.
    fn padded(der: usize, inside: usize, after: usize) -> Vec<u8> {
        let mut e = ((8 + der + inside) as u32).to_le_bytes().to_vec();
        e.extend_from_slice(&[0x00, 0x02, 0x02, 0x00]);
        e.extend_from_slice(&der_sequence(der));
        e.resize(e.len() + inside + after, 0);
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
    fn zero_padding_after_the_signature_is_accepted_up_to_7_bytes_inside_and_7_after() {
        // The real image's shape: DER of 1985 bytes, 7 bytes of padding inside dwLength.
        let f = grown(0, &padded(1985, 7, 0));
        assert_eq!(Pe::parse(&f).unwrap().signature, &der_sequence(1985)[..]);
        // Any padding inside and after, each at most 7: the signature is the element alone.
        for inside in 0..=7 {
            for after in 0..=7 {
                let f = grown(0, &padded(0x200, inside, after));
                let pe = Pe::parse(&f).unwrap();
                assert_eq!(pe.signature, &der_sequence(0x200)[..], "{inside} + {after}");
            }
        }
    }

    #[test]
    fn padding_that_is_not_7_zero_bytes_or_fewer_is_refused() {
        let signature = Err(Refusal::SignatureMalformed(Signed::Uki));
        let got = |e: &[u8]| Pe::parse(&grown(0, e)).map(|pe| pe.signature.len());
        // 8 or more inside dwLength: a second element or data, zeros or not.
        for inside in [8, 9, 16, 64] {
            assert_eq!(got(&padded(0x200, inside, 0)), signature, "{inside} inside");
            assert_eq!(got(&padded(0x200, inside, 7)), signature, "{inside} inside");
        }
        // 8 or more after dwLength is another entry.
        for after in [8, 16] {
            assert_eq!(
                got(&padded(0x200, 0, after)),
                Err(Refusal::UkiSignatureCount)
            );
            assert_eq!(
                got(&padded(0x200, 7, after)),
                Err(Refusal::UkiSignatureCount)
            );
        }
        // A byte that is not zero, at each place of the padding, inside or after.
        for (inside, after) in [(7, 0), (7, 7), (0, 7), (3, 4)] {
            for at in 0..inside + after {
                let mut e = padded(0x200, inside, after);
                let n = e.len() - inside - after + at;
                e[n] = 1;
                let want = if at < inside {
                    signature
                } else {
                    Err(Refusal::PeTrailingData)
                };
                assert_eq!(got(&e), want, "{inside} + {after}, byte {at}");
            }
        }
        // A second DER element inside dwLength is not padding.
        let mut e = padded(0x200, 2, 0);
        let n = e.len() - 2;
        e[n..].copy_from_slice(&[0x30, 0x00]);
        assert_eq!(got(&e), signature);
        // The element must be whole in dwLength and well formed.
        assert_eq!(got(&padded(0x200, 0, 0)), Ok(0x200));
        let mut e = padded(0x200, 0, 0);
        set32(&mut e, 0, 8 + 0x200 - 1);
        e.extend_from_slice(&[0]);
        assert_eq!(got(&e), signature);
        let mut e = padded(0x200, 0, 0);
        e[9] = 0x80; // an indefinite length
        assert_eq!(got(&e), signature);
        assert_eq!(got(&[8, 0, 0, 0, 0, 2, 2, 0]), signature); // no data at all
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
