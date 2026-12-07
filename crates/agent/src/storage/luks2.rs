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
//! are zeros or begin with the primary's magic, the next 16 KiB zeros or the secondary's magic;
//! other content there (a file system, a partition table, data: a device that is not the one this
//! node formatted) counts as a key slot.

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
const LAYOUT: [(std::ops::Range<usize>, &[u8; 6]); 2] =
    [(0..0x4000, PRIMARY), (0x4000..0x8000, SECONDARY)];

/// What `head`, the first bytes of a device (at least the largest header and its secondary copy),
/// holds.
pub fn slots(head: &[u8]) -> Slots {
    if head.iter().all(|&b| b == 0) {
        return Slots::Blank;
    }
    let shaped = LAYOUT.iter().all(|(at, magic)| {
        head.get(at.clone())
            .is_some_and(|h| h.starts_with(*magic) || h.iter().all(|&b| b == 0))
    });
    if !shaped {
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
        for (i, b) in a[0x8000..0x10_0000].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(151).wrapping_add(7);
        }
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
    fn a_copy_at_the_wrong_offset_is_ignored() {
        // A secondary whose own offset field says it belongs elsewhere.
        let mut a = area();
        put_claiming(&mut a, 0x4000, 0x8000, SECONDARY, b"sha256", ONE);
        assert_eq!(slots(&a), Slots::NoKeySlot);
    }
}
