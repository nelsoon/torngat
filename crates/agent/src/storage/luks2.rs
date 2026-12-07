//! Reads what a LUKS2 header area holds, without writing to it: whether a key slot may open the
//! volume. Only for a volume this node began formatting that does not open: one whose header has no
//! usable key slot was cut during its first format and never held data.
//!
//! Each copy of the header (the primary at 0, the secondary at one of the offsets cryptsetup looks
//! at) is checked as cryptsetup checks it: magic, version 2, its size and offset, and the SHA-256
//! of the whole header with the checksum field zeroed. A copy that fails these is ignored, as
//! cryptsetup ignores it. Anything this reader cannot judge (another checksum algorithm, another
//! version, JSON that does not parse) counts as a key slot: never a reason to wipe.
//!
//! Nor is anything that a cut format of a blank device cannot leave. The node formats with
//! cryptsetup's default metadata size (16 KiB): the primary header in the first 16 KiB, the
//! secondary in the next 16 KiB, the key slot area (random bytes) after them. So the first 16 KiB
//! are zeros or begin with the primary's magic, the next 16 KiB zeros or the secondary's magic, and
//! every 4 KiB block after them is zeros or looks random (see [`random_looking`]). Content with
//! structure there (a file system's metadata, a partition table, text) counts as a key slot. This
//! goes by shape, not by a list of known formats.
//!
//! It is no proof that the device holds nothing: the first 32 KiB are checked only by how they
//! start, and random-looking content is not told apart from key slot material, so zeros then random
//! data, or a LUKS2 volume whose two headers were erased, read as a cut format. The protection is
//! the precondition (the record of a first format is set only after the node read the first 16 MiB
//! as zero, and nothing writes to the volume before it is `formatted`); this check only narrows what
//! a wrong device path could cost.
//!
//! A known limit, which fails closed: a power loss can tear a 4 KiB block of the key slot area
//! (some sectors random, the rest still the zeros of the wipe). Such a block is not random-looking,
//! so the volume gets an error and is never wiped; the operator checks it by hand.

use sha2::{Digest, Sha256};

/// What the header area of a device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slots {
    /// Only zeros.
    Blank,
    /// No copy of the header that cryptsetup would use has a key slot: nothing could ever open it.
    NoKeySlot,
    /// A copy has a key slot, or this reader cannot tell.
    KeySlot,
}

const PRIMARY: &[u8; 6] = b"LUKS\xba\xbe";
const SECONDARY: &[u8; 6] = b"SKUL\xba\xbe";
/// The header sizes cryptsetup makes, also the offsets where it looks for the secondary copy.
const SIZES: [usize; 9] = [
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x10_0000, 0x20_0000, 0x40_0000,
];
const BINARY: usize = 4096;
const CSUM: std::ops::Range<usize> = 448..512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// Not a header cryptsetup would use (torn, or not there).
    Ignored,
    Valid {
        key_slot: bool,
    },
    /// A header this reader cannot judge.
    Unknown,
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The copy of the header that starts at `offset` of `head`, with `magic`.
fn copy(head: &[u8], offset: usize, magic: &[u8; 6]) -> Found {
    let Some(bin) = head.get(offset..offset + BINARY) else {
        return Found::Ignored;
    };
    if &bin[..6] != magic {
        return Found::Ignored;
    }
    if bin[6..8] != [0, 2] {
        return Found::Unknown;
    }
    let size = be64(bin, 8).and_then(|s| usize::try_from(s).ok());
    let size = match size {
        Some(s) if SIZES.contains(&s) => s,
        _ => return Found::Ignored,
    };
    if be64(bin, 256) != u64::try_from(offset).ok() {
        return Found::Ignored;
    }
    let alg = &bin[72..104];
    let alg = &alg[..alg.iter().position(|&b| b == 0).unwrap_or(alg.len())];
    if alg != b"sha256" {
        return Found::Unknown;
    }
    let Some(whole) = head.get(offset..offset + size) else {
        return Found::Ignored;
    };
    let mut h = Sha256::new();
    h.update(&whole[..CSUM.start]);
    h.update([0u8; 64]);
    h.update(&whole[CSUM.end..]);
    let digest = h.finalize();
    let stored = &whole[CSUM];
    if stored[..32] != digest[..] {
        return Found::Ignored;
    }
    // The digest matches, but the rest of the field is not zero: cryptsetup may still use it.
    if stored[32..].iter().any(|&b| b != 0) {
        return Found::Unknown;
    }
    let json = &whole[BINARY..];
    let json = &json[..json.iter().position(|&b| b == 0).unwrap_or(json.len())];
    match serde_json::from_slice::<serde_json::Value>(json) {
        Ok(v) => match v.get("keyslots").and_then(|k| k.as_object()) {
            Some(k) => Found::Valid {
                key_slot: !k.is_empty(),
            },
            None => Found::Unknown,
        },
        Err(_) => Found::Unknown,
    }
}

/// Where the node's format puts each copy of the header, with its magic: what a cut format of a
/// blank device leaves there is zeros or a (maybe torn) copy that begins with that magic.
pub(super) const LAYOUT: [(std::ops::Range<usize>, &[u8; 6]); 2] =
    [(0..0x4000, PRIMARY), (0x4000..0x8000, SECONDARY)];

/// The blocks of the key slot area, each all zeros or random-looking in a cut format.
const BLOCK: usize = 4096;

/// The most times one byte value may appear in a random-looking block. In a uniformly random
/// 4 KiB block each value's count is Binomial(4096, 1/256), mean 16: the chance that any of the
/// 256 values appears more than 55 times is below 1.3e-12 (exact binomial tail, union bound).
const MOST_OF_ONE_BYTE: u16 = 55;

/// Whether `block` (4 KiB) looks random: no byte value more than [`MOST_OF_ONE_BYTE`] times, and no
/// 8-byte sequence twice. A random block has a repeated 8-byte sequence with a chance below 5e-13
/// (4089 windows: about 4089² / 2 pairs, each equal with chance 2^-64; also two windows that
/// overlap, whose equality is still 8 independent byte equalities). So a random block is taken
/// for something else with a chance below 2e-12, below 1e-8 for the 4088 blocks of a device: a
/// refusal is an error on the volume, never a wipe. Mostly-zero blocks (a file system's metadata),
/// text and anything that repeats are not random-looking.
fn random_looking(block: &[u8]) -> bool {
    let mut counts = [0u16; 256];
    for &b in block {
        counts[usize::from(b)] += 1;
    }
    if counts.iter().any(|&c| c > MOST_OF_ONE_BYTE) {
        return false;
    }
    let mut windows: Vec<u64> = block
        .windows(8)
        .map(|w| {
            let mut a = [0u8; 8];
            a.copy_from_slice(w);
            u64::from_le_bytes(a)
        })
        .collect();
    windows.sort_unstable();
    windows.windows(2).all(|p| p[0] != p[1])
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

/// What `head`, the first bytes of a device (at least the largest header and its secondary copy),
/// holds.
pub fn slots(head: &[u8]) -> Slots {
    if zero(head) {
        return Slots::Blank;
    }
    let headers = LAYOUT.iter().all(|(at, magic)| {
        head.get(at.clone())
            .is_some_and(|h| h.starts_with(*magic) || zero(h))
    });
    let key_slot_area = head
        .get(LAYOUT[1].0.end..)
        .unwrap_or_default()
        .chunks(BLOCK)
        .all(|b| zero(b) || random_looking(b));
    if !(headers && key_slot_area) {
        return Slots::KeySlot;
    }
    if copies(head).any(|c| matches!(c, Found::Unknown | Found::Valid { key_slot: true })) {
        Slots::KeySlot
    } else {
        Slots::NoKeySlot
    }
}

/// Every place cryptsetup looks for a copy of the header, and what it holds.
fn copies(head: &[u8]) -> impl Iterator<Item = Found> + '_ {
    std::iter::once(copy(head, 0, PRIMARY))
        .chain(SIZES.iter().map(move |&at| copy(head, at, SECONDARY)))
}

/// Whether this reader can judge every copy of the header in `head`: if not, [`slots`] says
/// [`Slots::KeySlot`] without knowing. For the lab test, which tells the two apart.
pub fn judged(head: &[u8]) -> bool {
    copies(head).all(|c| c != Found::Unknown)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const AREA: usize = 1 << 23;

    /// A header copy as cryptsetup writes it: `magic` at `offset`, 16 KiB, with `json`.
    fn put(head: &mut [u8], offset: usize, magic: &[u8; 6], alg: &[u8], json: &str) {
        put_claiming(head, offset, offset, magic, alg, json);
    }

    /// The same, with `claimed` in its own offset field.
    fn put_claiming(
        head: &mut [u8],
        offset: usize,
        claimed: usize,
        magic: &[u8; 6],
        alg: &[u8],
        json: &str,
    ) {
        let size = 0x4000;
        let h = &mut head[offset..offset + size];
        h.fill(0);
        h[..6].copy_from_slice(magic);
        h[6..8].copy_from_slice(&[0, 2]);
        h[8..16].copy_from_slice(&(size as u64).to_be_bytes());
        h[16..24].copy_from_slice(&2u64.to_be_bytes());
        h[72..72 + alg.len()].copy_from_slice(alg);
        h[256..264].copy_from_slice(&(claimed as u64).to_be_bytes());
        h[BINARY..BINARY + json.len()].copy_from_slice(json.as_bytes());
        let digest = Sha256::digest(&*h);
        h[CSUM.start..CSUM.start + 32].copy_from_slice(&digest);
    }

    const EMPTY: &str = r#"{"keyslots":{},"tokens":{},"segments":{"0":{"type":"crypt"}},"digests":{"0":{"keyslots":[],"segments":["0"]}},"config":{}}"#;
    const ONE: &str = r#"{"keyslots":{"0":{"type":"luks2"}},"tokens":{},"segments":{"0":{"type":"crypt"}},"digests":{"0":{"keyslots":["0"],"segments":["0"]}},"config":{}}"#;

    fn area() -> Vec<u8> {
        let mut a = vec![0u8; AREA];
        // The key slot area of a cut format: random bytes from 32 KiB on.
        getrandom::fill(&mut a[0x8000..0x10_0000]).unwrap();
        a
    }

    #[test]
    fn zeros_are_blank() {
        assert_eq!(slots(&vec![0u8; AREA]), Slots::Blank);
    }

    #[test]
    fn a_cut_format_has_no_key_slot() {
        // Headers still zero, the key slot area filled.
        assert_eq!(slots(&area()), Slots::NoKeySlot);
        // A torn primary (checksum wrong), the secondary not written yet.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", EMPTY);
        a[BINARY + 3] ^= 1;
        assert_eq!(slots(&a), Slots::NoKeySlot);
        // Both written, with no key slot yet.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", EMPTY);
        put(&mut a, 0x4000, SECONDARY, b"sha256", EMPTY);
        assert_eq!(slots(&a), Slots::NoKeySlot);
        // The primary torn while it got its key slot; the secondary valid without one.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", ONE);
        put(&mut a, 0x4000, SECONDARY, b"sha256", EMPTY);
        a[BINARY + 3] ^= 1;
        assert_eq!(slots(&a), Slots::NoKeySlot);
    }

    #[test]
    fn a_key_slot_in_any_valid_copy_counts() {
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", ONE);
        assert_eq!(slots(&a), Slots::KeySlot);
        // The primary gone, the secondary valid with a key slot.
        let mut a = area();
        put(&mut a, 0x4000, SECONDARY, b"sha256", ONE);
        assert_eq!(slots(&a), Slots::KeySlot);
        // A secondary at another offset cryptsetup looks at.
        let mut a = area();
        put(&mut a, 0x20000, SECONDARY, b"sha256", ONE);
        assert_eq!(slots(&a), Slots::KeySlot);
    }

    #[test]
    fn what_cannot_be_judged_counts_as_a_key_slot() {
        // Another checksum algorithm.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha512", EMPTY);
        assert_eq!(slots(&a), Slots::KeySlot);
        // JSON that does not parse, under a valid checksum.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", "{not json");
        assert_eq!(slots(&a), Slots::KeySlot);
        // A matching digest with something after it in the checksum field.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", EMPTY);
        a[CSUM.start + 40] = 1;
        assert_eq!(slots(&a), Slots::KeySlot);
        // Another version (LUKS1).
        let mut a = area();
        a[..6].copy_from_slice(PRIMARY);
        a[6..8].copy_from_slice(&[0, 1]);
        assert_eq!(slots(&a), Slots::KeySlot);
        assert!(!judged(&a));
        // What it judges: a key slot it found.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", ONE);
        assert!(judged(&a));
    }

    #[test]
    fn what_a_cut_format_cannot_leave_counts_as_a_key_slot() {
        // An ext4 file system: its superblock magic at 1024 + 56.
        let mut a = area();
        a[1024 + 56..1024 + 58].copy_from_slice(&0xef53u16.to_le_bytes());
        assert_eq!(slots(&a), Slots::KeySlot);
        // An MBR (boot signature at 510) and a GPT header (at 512).
        let mut a = area();
        a[510..512].copy_from_slice(&[0x55, 0xaa]);
        a[512..520].copy_from_slice(b"EFI PART");
        assert_eq!(slots(&a), Slots::KeySlot);
        // Plain data from the first byte.
        let mut a = area();
        for (i, b) in a[..0x8000].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(1);
        }
        assert_eq!(slots(&a), Slots::KeySlot);
        // Data where the secondary goes, the primary valid without a key slot.
        let mut a = area();
        put(&mut a, 0, PRIMARY, b"sha256", EMPTY);
        a[0x4000 + 100] = 1;
        assert_eq!(slots(&a), Slots::KeySlot);
        // Something else where the secondary goes: its magic at the primary's place.
        let mut a = area();
        a[0x4000..0x4006].copy_from_slice(PRIMARY);
        assert_eq!(slots(&a), Slots::KeySlot);
    }

    #[test]
    fn the_key_slot_area_holds_only_zeros_or_random_blocks() {
        // A file system's superblock after the headers (btrfs, at 64 KiB): mostly zeros.
        let mut a = area();
        a[0x10000..0x11000].fill(0);
        a[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        a[0x10020..0x10030].copy_from_slice(&[0x5a; 16]);
        assert_eq!(slots(&a), Slots::KeySlot);
        // The same block in an area that is otherwise zeros.
        let mut a = vec![0u8; AREA];
        a[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        assert_eq!(slots(&a), Slots::KeySlot);
        // A block of text.
        let mut a = area();
        let text = b"The quick brown fox jumps over the lazy dog, again and again; ";
        for (i, b) in a[0x20000..0x21000].iter_mut().enumerate() {
            *b = text[(i * 7 + i / 61) % text.len()];
        }
        assert_eq!(slots(&a), Slots::KeySlot);
        // A repeating pattern in which every byte value is as frequent as in random data.
        let mut a = area();
        for (i, b) in a[0x30000..0x31000].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(151).wrapping_add(7);
        }
        assert_eq!(slots(&a), Slots::KeySlot);
        // 512 random bytes, eight times.
        let mut a = area();
        let mut r = [0u8; 512];
        getrandom::fill(&mut r).unwrap();
        for c in a[0x40000..0x41000].chunks_mut(512) {
            c.copy_from_slice(&r);
        }
        assert_eq!(slots(&a), Slots::KeySlot);
        // Zeros and random blocks, in any order, are what a cut format leaves.
        let mut a = area();
        a[0x50000..0x60000].fill(0);
        getrandom::fill(&mut a[0x200000..0x280000]).unwrap();
        assert_eq!(slots(&a), Slots::NoKeySlot);
    }

    #[test]
    fn random_blocks_look_random() {
        let mut b = vec![0u8; BLOCK * 1024];
        getrandom::fill(&mut b).unwrap();
        assert!(b.chunks(BLOCK).all(random_looking));
    }

    #[test]
    fn a_copy_at_the_wrong_offset_is_ignored() {
        // A secondary whose own offset field says it belongs elsewhere.
        let mut a = area();
        put_claiming(&mut a, 0x4000, 0x8000, SECONDARY, b"sha256", ONE);
        assert_eq!(slots(&a), Slots::NoKeySlot);
    }
}
