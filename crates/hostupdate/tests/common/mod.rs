//! Fixtures (`vectors-add-only/`, made by its `make.py` with sbsign and openssl) and a node and
//! bundle that pass every check.

#![allow(dead_code, clippy::unwrap_used)]

use torngat_hostupdate::{Bundle, ImageCertificate, Node, Partition, RootHash};
use uuid::{Uuid, uuid};

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors-add-only/",
            $name
        ))
    };
}
#[allow(unused_imports)]
pub(crate) use vector;

// The `l1-` vectors: UKIs whose `.osrel` states `TORNGAT_LAYOUT=1`.
pub const UKI: &[u8] = vector!("l1-uki.efi");
pub const IMAGE_CRT: &[u8] = vector!("l1-image.crt");
pub const DEV_CRT: &[u8] = vector!("l1-dev.crt");
// The `l2-` vectors: a UKI with base relocations, as the image build writes it.
pub const L2_UKI: &[u8] = vector!("l2-uki.efi");
pub const L2_CRT: &[u8] = vector!("l2-image.crt");
pub const L2_VERITY_SIG: &[u8] = vector!("l2-verity-sig.json");
// The `l3-` vectors: the same UKI, its signature entry padded inside dwLength as on a real image.
pub const L3_UKI: &[u8] = vector!("l3-uki.efi");
pub const L3_CRT: &[u8] = vector!("l3-image.crt");
pub const L3_VERITY_SIG: &[u8] = vector!("l3-verity-sig.json");
pub const PCR: &[u8] = vector!("pcr.pem");
pub const PCR_OTHER: &[u8] = vector!("pcr-other.pem");
pub const VERITY_SIG: &[u8] = vector!("l1-verity-sig.json");
pub const VERSION: &str = "2026.2.0";
pub const RUNNING: &str = "2026.1.0";

/// The root hash the fixtures' `usrhash=` names and their signature partitions sign.
pub fn root_hash() -> RootHash {
    let text = std::str::from_utf8(vector!("root-hash.txt")).unwrap();
    RootHash::from_hex(text.trim_end()).unwrap()
}

/// The root hash of the running `/usr` (slot A).
pub fn booted() -> RootHash {
    RootHash::from_hex(&format!("{}{}", "ab".repeat(16), "cd".repeat(16))).unwrap()
}

/// A signature partition as `systemd-repart` writes it: the JSON, then NULs to 16 KiB.
pub fn partition(json: &[u8]) -> Vec<u8> {
    let mut p = json.to_vec();
    p.resize(torngat_hostupdate::verity::VERITY_SIG_SIZE, 0);
    p
}

pub fn l2_certificate() -> ImageCertificate {
    ImageCertificate::from_pem(L2_CRT).unwrap()
}

pub fn l3_certificate() -> ImageCertificate {
    ImageCertificate::from_pem(L3_CRT).unwrap()
}

pub fn image_certificate() -> ImageCertificate {
    ImageCertificate::from_pem(IMAGE_CRT).unwrap()
}

const ESP: Uuid = uuid!("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
const USR: Uuid = uuid!("8484680c-9521-48c6-9c11-b0720656f69e");
const USR_VERITY: Uuid = uuid!("77ff5f63-e7b6-4633-acf4-1565b864c0e6");
const USR_VERITY_SIG: Uuid = uuid!("e7bb33fb-06cf-4e81-8273-e543b413e2e2");
const ROOT: Uuid = uuid!("4f68bce3-e8cd-4db1-96e7-fbcaf984b709");
const MIB: u64 = 1 << 20;

/// Labels of a slot holding `version`.
pub fn labels(version: &str) -> [String; 3] {
    [
        format!("torngat_{version}"),
        format!("torngat_{version}_verity"),
        format!("torngat_{version}_verity_sig"),
    ]
}

pub fn empty() -> [String; 3] {
    ["_empty".into(), "_empty".into(), "_empty".into()]
}

/// An installed node's disk: slot A booted (the halves of [`booted`]) and holding `a`, slot B
/// with labels `b`.
pub struct Disk {
    pub labels: [String; 6],
    pub uuids: [Uuid; 8],
    pub types: [Uuid; 8],
    pub sizes: [u64; 8],
}

impl Disk {
    pub fn new(a: [String; 3], b: [String; 3]) -> Self {
        let (usr, verity) = booted().uuids();
        let n = |i: u8| Uuid::from_bytes([i; 16]);
        let slot = [USR, USR_VERITY, USR_VERITY_SIG];
        let slot_sizes = [3 * 1024 * MIB, 256 * MIB, 16 * 1024];
        let [a0, a1, a2] = a;
        let [b0, b1, b2] = b;
        Self {
            labels: [a0, a1, a2, b0, b1, b2],
            uuids: [n(1), usr, verity, n(4), n(5), n(6), n(7), n(8)],
            types: [
                ESP, slot[0], slot[1], slot[2], slot[0], slot[1], slot[2], ROOT,
            ],
            sizes: [
                512 * MIB,
                slot_sizes[0],
                slot_sizes[1],
                slot_sizes[2],
                slot_sizes[0],
                slot_sizes[1],
                slot_sizes[2],
                100 << 30,
            ],
        }
    }

    pub fn good() -> Self {
        Self::new(labels(RUNNING), empty())
    }

    pub fn partitions(&self) -> Vec<Partition<'_>> {
        (0..8)
            .map(|i| Partition {
                type_uuid: self.types[i],
                uuid: self.uuids[i],
                label: match i {
                    0 => "esp",
                    7 => "root",
                    _ => &self.labels[i - 1],
                },
                size: self.sizes[i],
            })
            .collect()
    }
}

/// The bundle's file names for `version` and root hash `hash`.
pub struct Names {
    pub uki: String,
    pub usr: String,
    pub verity: String,
    pub verity_sig: String,
}

impl Names {
    pub fn new(version: &str, hash: &RootHash) -> Self {
        let (usr, verity) = hash.uuids();
        Self {
            uki: format!("torngat_{version}.efi"),
            usr: format!("torngat_{version}.usr-x86-64.{}.raw", usr.simple()),
            verity: format!(
                "torngat_{version}.usr-x86-64-verity.{}.raw",
                verity.simple()
            ),
            verity_sig: format!(
                "torngat_{version}.usr-x86-64-verity-sig.{}.raw",
                Uuid::from_bytes([9; 16]).simple()
            ),
        }
    }

    pub fn good() -> Self {
        Self::new(VERSION, &root_hash())
    }

    pub fn bundle<'a>(&'a self, uki: &'a [u8], verity_sig: &'a [u8]) -> Bundle<'a> {
        Bundle {
            uki_name: &self.uki,
            uki,
            usr_name: &self.usr,
            verity_name: &self.verity,
            verity_sig_name: &self.verity_sig,
            verity_sig,
        }
    }
}

pub fn node<'a>(certificate: &'a ImageCertificate, disk: &'a [Partition<'a>]) -> Node<'a> {
    Node {
        certificate,
        pcr_public_key: PCR,
        running_version: RUNNING,
        booted_usrhash: booted(),
        disk,
    }
}

/// xorshift64: deterministic, no dependency (a failure reproduces with its seed).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A copy of `input` with 1 to 4 bytes changed, sometimes to a boundary value (0, 0xFF), and
    /// sometimes cut; with the positions changed.
    pub fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        for _ in 0..=self.below(4) {
            let at = self.below(out.len());
            out[at] = match self.below(3) {
                0 => 0,
                1 => 0xFF,
                _ => self.next() as u8,
            };
        }
        if self.below(4) == 0 {
            out.truncate(self.below(out.len()));
        }
        out
    }
}
