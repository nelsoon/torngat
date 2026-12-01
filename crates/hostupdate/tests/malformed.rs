//! Malformed input is refused and never panics: every cut point, deterministic random changes
//! (a fixed seed, so a failure reproduces), each PE shape rule on a patched header, and each
//! limit's gate at the limit and one over (that a valid input at the limit is accepted is tested
//! in the unit tests of `pe`, `cmdline`, `osrel`, `uki` and `cert`, except for the section count).

#![allow(clippy::unwrap_used)]

mod common;

use base64::Engine as _;
use common::*;
use torngat_hostupdate::pe::{MAX_SECTIONS, MAX_SIGNATURE_SIZE, MAX_UKI_SIZE};
use torngat_hostupdate::{Refusal, Signed, uki, verity};

/// Offsets in the fixtures' PE headers (`make.py`: the PE header at 0x80).
const COFF: usize = 0x84;
const OPT: usize = 0x98;
const SECURITY: usize = OPT + 144;
const TABLE: usize = OPT + 240;
const CHECKSUM: usize = OPT + 64;

fn le32(f: &[u8], at: usize) -> usize {
    u32::from_le_bytes(f[at..at + 4].try_into().unwrap()) as usize
}

fn set32(f: &mut [u8], at: usize, v: usize) {
    f[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

fn set16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

/// Field `field` (byte offset in the 40-byte header) of section `i`.
fn section(i: usize, field: usize) -> usize {
    TABLE + 40 * i + field
}

fn check_uki(f: &[u8]) -> Result<torngat_hostupdate::RootHash, Refusal> {
    uki::check(f, &image_certificate(), PCR, VERSION)
}

/// The fixture UKI with `content_info` as its one signature, laid out as sbsign lays it out.
fn with_signature(content_info: &[u8]) -> Vec<u8> {
    let table = le32(UKI, SECURITY);
    let mut f = UKI[..table].to_vec();
    f.extend_from_slice(&((8 + content_info.len()) as u32).to_le_bytes());
    f.extend_from_slice(&[0x00, 0x02, 0x02, 0x00]);
    f.extend_from_slice(content_info);
    f.resize(f.len().next_multiple_of(8), 0);
    let size = f.len() - table;
    set32(&mut f, SECURITY + 4, size);
    f
}

/// The fixture UKI's signature (ContentInfo).
fn uki_signature() -> &'static [u8] {
    let table = le32(UKI, SECURITY);
    &UKI[table + 8..table + le32(UKI, table)]
}

/// The fixture verity signature (DER), and a partition holding another one.
fn verity_signature() -> Vec<u8> {
    let text = std::str::from_utf8(VERITY_SIG).unwrap();
    let b64 = text
        .split("\"signature\":\"")
        .nth(1)
        .unwrap()
        .trim_end_matches("\"}");
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap()
}

fn verity_with(der: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(VERITY_SIG).unwrap();
    let head = text.split("\"signature\":\"").next().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    partition(format!("{head}\"signature\":\"{b64}\"}}").as_bytes())
}

fn check_verity(p: &[u8]) -> Result<(), Refusal> {
    verity::check(p, &image_certificate(), &root_hash())
}

#[test]
fn the_rebuilt_fixtures_still_pass() {
    assert_eq!(with_signature(uki_signature()), UKI);
    assert!(check_uki(UKI).is_ok());
    assert_eq!(check_verity(&verity_with(&verity_signature())), Ok(()));
}

#[test]
fn every_cut_is_refused() {
    for cut in 0..UKI.len() {
        assert!(check_uki(&UKI[..cut]).is_err(), "UKI cut at {cut}");
    }
    let sig = uki_signature();
    for cut in 0..sig.len() {
        assert!(
            check_uki(&with_signature(&sig[..cut])).is_err(),
            "Authenticode cut at {cut}"
        );
    }
    let der = verity_signature();
    for cut in 0..der.len() {
        assert!(
            check_verity(&verity_with(&der[..cut])).is_err(),
            "PKCS#7 cut at {cut}"
        );
    }
    let json = VERITY_SIG;
    for cut in 0..json.len() {
        assert!(
            check_verity(&partition(&json[..cut])).is_err(),
            "JSON cut at {cut}"
        );
    }
}

#[test]
fn random_changes_are_refused() {
    // Not every byte is signed: the PE checksum and a few fields of the signature container (the
    // signer's signature-algorithm identifier form, NULL or absent algorithm parameters) can
    // change without affecting acceptance. The seeded changes below do not hit the latter; the
    // checksum is allowed for.
    let mut rng = Rng(0x5EED_0087);
    for _ in 0..3000 {
        let f = rng.mutate(UKI);
        let changed: Vec<usize> = (0..f.len()).filter(|&i| f[i] != UKI[i]).collect();
        let got = check_uki(&f);
        // The checksum is outside the digest (and the firmware ignores it): only it may change.
        if f.len() == UKI.len() && changed.iter().all(|i| (CHECKSUM..CHECKSUM + 4).contains(i)) {
            assert!(got.is_ok(), "{changed:?}");
        } else {
            assert!(
                got.is_err(),
                "UKI changed at {changed:?}, length {}",
                f.len()
            );
        }
    }
    let sig = uki_signature();
    for _ in 0..2000 {
        let s = rng.mutate(sig);
        if s != sig {
            assert!(
                check_uki(&with_signature(&s)).is_err(),
                "Authenticode {s:02x?}"
            );
        }
    }
    let der = verity_signature();
    for _ in 0..2000 {
        let s = rng.mutate(&der);
        if s != der {
            assert!(check_verity(&verity_with(&s)).is_err(), "PKCS#7 {s:02x?}");
        }
    }
    let p = partition(VERITY_SIG);
    for _ in 0..2000 {
        let m = rng.mutate(&p);
        if m != p {
            assert!(check_verity(&m).is_err());
        }
    }
}

#[test]
fn each_pe_shape_rule_has_its_refusal() {
    let table = le32(UKI, SECURITY);
    let length = le32(UKI, table);
    let last = 5; // .linux
    let image_end = le32(UKI, section(last, 12)) + le32(UKI, section(last, 8));
    let patch = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut f = UKI.to_vec();
        change(&mut f);
        check_uki(&f)
    };
    type Patch = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(Patch, Refusal)> = vec![
        (Box::new(|f| f[0] = b'X'), Refusal::PeMalformed),
        (
            Box::new(|f| set32(f, 0x3C, 0x7FFF_FFFF)),
            Refusal::PeMalformed,
        ),
        (Box::new(|f| f[0x80] = b'X'), Refusal::PeMalformed),
        (Box::new(|f| set16(f, COFF, 0x14C)), Refusal::PeNotX86_64),
        (Box::new(|f| set16(f, OPT, 0x10B)), Refusal::PeNotX86_64),
        (Box::new(|f| set16(f, COFF + 2, 0)), Refusal::PeSectionCount),
        (
            Box::new(|f| set32(f, COFF + 8, 0x1000)),
            Refusal::PeSymbolTable,
        ),
        (Box::new(|f| set32(f, COFF + 12, 1)), Refusal::PeSymbolTable),
        (Box::new(|f| set32(f, OPT + 108, 4)), Refusal::UkiUnsigned),
        (Box::new(|f| set32(f, OPT + 108, 17)), Refusal::PeMalformed),
        // A base relocation directory (index 5) that is not empty and lies in no section (the
        // fixture's RVA is 0, the headers).
        (
            Box::new(|f| set32(f, OPT + 112 + 8 * 5 + 4, 8)),
            Refusal::PeRelocationsMalformed,
        ),
        (Box::new(|f| set16(f, COFF + 16, 232)), Refusal::PeMalformed),
        (
            Box::new(|f| set32(f, OPT + 60, 0x180)),
            Refusal::PeMalformed,
        ),
        // Names as systemd-stub compares them (up to the first NUL).
        (
            Box::new(|f| f[section(1, 0)..][..8].copy_from_slice(b".cmdline")),
            Refusal::PeSectionNameTwice,
        ),
        (
            Box::new(|f| f[section(4, 0)..][..8].copy_from_slice(b".text\0\0\0")),
            Refusal::PeSectionNameTwice,
        ),
        (
            Box::new(|f| f[section(4, 0)..][..8].copy_from_slice(b".profile")),
            Refusal::PeProfileSection,
        ),
        (
            Box::new(|f| f[section(1, 0)..][..8].copy_from_slice(b".osrel\0X")),
            Refusal::PeMalformed,
        ),
        // File layout.
        (
            Box::new(|f| set32(f, section(3, 20), le32(UKI, section(3, 20)) + 0x200)),
            Refusal::PeSectionsNotContiguous,
        ),
        (
            Box::new(|f| set32(f, section(2, 16), le32(UKI, section(2, 16)) + 0x200)),
            Refusal::PeSectionsNotContiguous,
        ),
        (
            Box::new(|f| set32(f, section(0, 20), 0x200)),
            Refusal::PeSectionsNotContiguous,
        ),
        // Memory layout.
        (
            Box::new(|f| set32(f, section(2, 12), le32(UKI, section(1, 12)))),
            Refusal::PeSectionsOverlap,
        ),
        (
            Box::new(|f| set32(f, section(1, 8), 0x1001)),
            Refusal::PeSectionsOverlap,
        ),
        (
            Box::new(|f| set32(f, section(0, 12), 0x200)),
            Refusal::PeSectionsOverlap,
        ),
        (
            Box::new(move |f| set32(f, OPT + 56, image_end - 1)),
            Refusal::PeSectionOutsideImage,
        ),
        (
            Box::new(|f| set32(f, section(5, 12), 0xFFFF_FF00)),
            Refusal::PeSectionOutsideImage,
        ),
        // The certificate table.
        (
            Box::new(|f| set32(f, SECURITY + 4, 0)),
            Refusal::UkiUnsigned,
        ),
        (Box::new(|f| f.push(0)), Refusal::PeTrailingData),
        (
            Box::new(|f| f.extend_from_slice(&[0; 8])),
            Refusal::PeTrailingData,
        ),
        (
            Box::new(move |f| set32(f, SECURITY, table - 8)),
            Refusal::PeTrailingData,
        ),
        (
            Box::new(move |f| set32(f, SECURITY, table + 8)),
            Refusal::PeTrailingData,
        ),
        (Box::new(move |f| set32(f, table, 7)), Refusal::PeMalformed),
        (
            Box::new(move |f| set32(f, table, UKI.len() - table + 1)),
            Refusal::PeMalformed,
        ),
        (
            Box::new(move |f| set16(f, table + 4, 0x0100)),
            Refusal::SignatureUnsupported(Signed::Uki),
        ),
        (
            Box::new(move |f| set16(f, table + 6, 0x0EF1)),
            Refusal::SignatureUnsupported(Signed::Uki),
        ),
        (
            Box::new(move |f| set32(f, table, length - 8)),
            Refusal::UkiSignatureCount,
        ),
    ];
    for (i, (change, want)) in cases.iter().enumerate() {
        assert_eq!(patch(change.as_ref()), Err(*want), "case {i}");
    }
    // Two signatures: a second certificate table entry after the first.
    let mut f = UKI.to_vec();
    f.extend_from_slice(&UKI[table..]);
    set32(&mut f, SECURITY + 4, 2 * (UKI.len() - table));
    assert_eq!(check_uki(&f), Err(Refusal::UkiSignatureCount));
    // A non-zero byte in the entry's alignment padding, when it has some.
    if !length.is_multiple_of(8) {
        let mut f = UKI.to_vec();
        *f.last_mut().unwrap() = 1;
        assert_eq!(check_uki(&f), Err(Refusal::PeTrailingData));
    }
    // Data between the last section and the signature: refused, padded to 8 or not.
    let mut f = UKI[..table].to_vec();
    f.extend_from_slice(&[1; 8]);
    f.extend_from_slice(&UKI[table..]);
    set32(&mut f, SECURITY, table + 8);
    assert_eq!(check_uki(&f), Err(Refusal::PeTrailingData));
}

#[test]
fn limits_at_the_limit_and_one_over() {
    // Each gate lets the input at the limit through to the next check (which then refuses these
    // inputs for another reason) and refuses one over; `pe::tests` has the UKI size and the
    // certificate table entry at the limit accepted. Only the section count has no such test.
    // UKI size.
    let at = vec![0; MAX_UKI_SIZE];
    assert_eq!(check_uki(&at), Err(Refusal::PeMalformed));
    let over = vec![0; MAX_UKI_SIZE + 1];
    assert_eq!(check_uki(&over), Err(Refusal::UkiTooLarge));
    drop((at, over));
    // Sections: 32 does not fit the fixture's headers, 33 is over the limit.
    let mut f = UKI.to_vec();
    set16(&mut f, COFF + 2, MAX_SECTIONS as u16);
    assert_eq!(check_uki(&f), Err(Refusal::PeMalformed));
    set16(&mut f, COFF + 2, MAX_SECTIONS as u16 + 1);
    assert_eq!(check_uki(&f), Err(Refusal::PeSectionCount));
    // The certificate table entry.
    let mut f = UKI.to_vec();
    set32(&mut f, SECURITY + 4, MAX_SIGNATURE_SIZE);
    assert_eq!(check_uki(&f), Err(Refusal::PeTrailingData));
    set32(&mut f, SECURITY + 4, MAX_SIGNATURE_SIZE + 1);
    assert_eq!(check_uki(&f), Err(Refusal::SignatureTooLarge(Signed::Uki)));
}

/// The relocation-carrying fixture (`make_l2.py`): section 5 is `.reloc`, section 1 `.rodata`.
mod relocations {
    use super::*;

    const RELOC: &[u8] = L2_UKI;
    const DIRECTORY: usize = OPT + 112 + 8 * 5;

    /// File offset of the one block's field `at` (0: page RVA, 4: size, 8 on: entries).
    fn block(at: usize) -> usize {
        le32(RELOC, section(5, 20)) + at
    }

    fn check(change: &dyn Fn(&mut Vec<u8>)) -> Result<torngat_hostupdate::RootHash, Refusal> {
        let mut f = RELOC.to_vec();
        change(&mut f);
        uki::check(&f, &l2_certificate(), PCR, VERSION)
    }

    #[test]
    fn the_fixture_passes_every_check() {
        assert_eq!(check(&|_| {}), Ok(root_hash()));
        // 0x88 bytes, 64 entries: 63 DIR64 and an ABSOLUTE.
        assert_eq!(le32(RELOC, DIRECTORY + 4), 0x88);
        assert_eq!(le32(RELOC, block(4)), 0x88);
    }

    #[test]
    fn a_malformed_table_is_refused() {
        for (what, change) in [
            (
                "page not aligned",
                (|f: &mut Vec<u8>| set32(f, block(0), 0x2001)) as fn(&mut Vec<u8>),
            ),
            ("block size 7", |f| set32(f, block(4), 7)),
            ("block size 6 over", |f| set32(f, block(4), 0x8A)),
            ("block size not a multiple of 4", |f| {
                set32(f, block(4), 0x86)
            }),
            ("block ends short of the table", |f| {
                set32(f, block(4), 0x84)
            }),
            ("directory outside its section", |f| {
                set32(f, DIRECTORY + 4, 0x89)
            }),
            ("directory in the headers", |f| set32(f, DIRECTORY, 0x100)),
        ] {
            assert_eq!(
                check(&change),
                Err(Refusal::PeRelocationsMalformed),
                "{what}"
            );
        }
    }

    #[test]
    fn an_unknown_entry_type_is_refused() {
        for kind in [1u16, 2, 3, 4, 5, 7, 8, 9, 11, 15] {
            let change = move |f: &mut Vec<u8>| {
                f[block(8)..][..2].copy_from_slice(&(kind << 12).to_le_bytes());
            };
            assert_eq!(
                check(&change),
                Err(Refusal::PeRelocationType),
                "type {kind}"
            );
        }
    }

    #[test]
    fn a_fixup_into_a_section_that_is_read_is_refused() {
        // Section 7 `.cmdline`, 6 `.osrel`, 10 `.pcrpkey`: point the block at each, at its first
        // byte and at its last 8.
        for (i, name) in [(7, ".cmdline"), (6, ".osrel"), (10, ".pcrpkey")] {
            for offset in [0u16, 8] {
                let change = move |f: &mut Vec<u8>| {
                    let address = le32(f, section(i, 12));
                    set32(f, block(0), address);
                    f[block(8)..][..2].copy_from_slice(&(10u16 << 12 | offset).to_le_bytes());
                };
                assert_eq!(
                    check(&change),
                    Err(Refusal::PeRelocationIntoReadSection),
                    "{name} +{offset}"
                );
            }
        }
        // A fixup in a section that is not read (`.linux`, 11) is accepted at the parse; the
        // signature no longer matches.
        let change = |f: &mut Vec<u8>| {
            let address = le32(f, section(11, 12));
            set32(f, block(0), address);
        };
        assert_eq!(check(&change), Err(Refusal::UkiDigestMismatch));
    }
}
