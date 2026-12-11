//! The whole stage sequence on files that stand for a disk (`testdisk`), with the signed fixtures
//! of `crates/hostupdate/tests/vectors-add-only` for the bundle: success, a failure and a power
//! cut at every call of the sequence, each refusal, the slot rule, and cancel.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;
use torngat_api::node::HostUpdate;
use torngat_hostupdate::verity::VERITY_SIG_SIZE;
use torngat_hostupdate::{Refusal, RootHash, Slot, Version, layout};
use uuid::Uuid;

use super::record::Record;
use super::state::{parse_uki_name, pending};
use super::testdisk::{self, FileDisk, SIZES};
use super::*;
use crate::host::{Boot, WRITE_INTERRUPTED};

const UKI: &[u8] = include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-uki.efi");
const IMAGE_CRT: &[u8] = include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-image.crt");
const VERITY_SIG: &[u8] =
    include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-verity-sig.json");
const PCR: &[u8] = include_bytes!("../../../hostupdate/tests/vectors-add-only/pcr.pem");
const PCR_OTHER: &[u8] = include_bytes!("../../../hostupdate/tests/vectors-add-only/pcr-other.pem");
const ROOT_HASH: &str = include_str!("../../../hostupdate/tests/vectors-add-only/root-hash.txt");
/// The version of the fixtures' boot image, which the node runs 2026.1.0 before.
const NEW: &str = "2026.2.0";
const RUNNING: &str = "2026.1.0";
const OLD: &str = "2025.12.3";
const RUNNING_UKI: &[u8] = b"the running boot image, which nothing may touch";
/// The boot the node runs, and a later one.
const BOOT: &str = "3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15";
const LATER_BOOT: &str = "9b2d4c6e-1a3f-4e5d-8c7b-6a5f4e3d2c1b";

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

fn booted(running: &str) -> Booted {
    Booted {
        running_version: running.into(),
        usrhash: RootHash::from_hex(&format!("{}{}", "ab".repeat(16), "cd".repeat(16))).unwrap(),
        pcr_public_key: PCR.to_vec(),
        certificate: IMAGE_CRT.to_vec(),
        boot_id: BOOT.into(),
    }
}

/// A record of `version` as the command writes it in the boot `BOOT`.
fn record_of(version: &str, installed: bool) -> Record {
    Record {
        version: v(version),
        generation: 1,
        time: when(),
        boot_id: BOOT.into(),
        installed,
    }
}

fn labels(version: &str) -> [String; 3] {
    layout::labels(v(version))
}

fn when() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_796_205_600).unwrap()
}

fn params() -> Params<'static> {
    Params {
        node: "n1",
        sizes: SIZES,
        now: when(),
    }
}

/// The contents of the bundle's partition files.
fn usr_bytes() -> Vec<u8> {
    vec![0xA1; usize::try_from(SIZES[0]).unwrap()]
}

fn verity_bytes() -> Vec<u8> {
    vec![0xB2; usize::try_from(SIZES[1]).unwrap()]
}

fn sig_bytes() -> Vec<u8> {
    let mut p = VERITY_SIG.to_vec();
    p.resize(VERITY_SIG_SIZE, 0);
    p
}

/// What is on a node's files that a run may change.
#[derive(Debug, Clone, PartialEq)]
struct Snapshot {
    table: Vec<PartInfo>,
    parts: Vec<Vec<u8>>,
    esp: BTreeMap<String, Vec<u8>>,
    record: Option<Vec<u8>>,
}

fn snapshot(d: &FileDisk) -> Snapshot {
    Snapshot {
        table: d.peek_table(),
        parts: (1..=6).map(|i| d.peek_partition(i)).collect(),
        esp: d
            .peek_boot_images()
            .into_iter()
            .map(|n| (n.clone(), d.peek_boot_image(&n)))
            .collect(),
        record: d.peek_record(),
    }
}

#[derive(Debug, Clone, Copy)]
enum Scenario {
    /// Slot B empty.
    Empty,
    /// Slot B holds the previous version, with its boot image.
    ReplacesOlder,
}

/// A node, and a bundle in a directory.
struct World {
    _tmp: tempfile::TempDir,
    disk: PathBuf,
    bundle: PathBuf,
}

impl World {
    fn new(scenario: Scenario) -> Self {
        let other = match scenario {
            Scenario::Empty => ["_empty"; 3].map(String::from),
            Scenario::ReplacesOlder => labels(OLD),
        };
        Self::with(RUNNING, Slot::A, &other)
    }

    fn with(running: &str, booted_slot: Slot, other: &[String; 3]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (disk, bundle) = (tmp.path().join("disk"), tmp.path().join("bundle"));
        std::fs::create_dir_all(&disk).unwrap();
        std::fs::create_dir_all(&bundle).unwrap();
        let d = FileDisk::create(
            &disk,
            booted(running),
            booted_slot,
            running,
            [&other[0], &other[1], &other[2]],
        );
        d.put_boot_image(&format!("torngat_{running}.efi"), RUNNING_UKI);
        if let Some(old) = other[0].strip_prefix("torngat_") {
            d.put_boot_image(&format!("torngat_{old}.efi"), b"an older boot image");
        }
        let hash = RootHash::from_hex(ROOT_HASH.trim_end()).unwrap();
        let (usr, verity) = hash.uuids();
        let sig = Uuid::from_bytes([9; 16]);
        let names = [
            format!("torngat_{NEW}.efi"),
            format!("torngat_{NEW}.usr-x86-64.{}.raw", usr.simple()),
            format!("torngat_{NEW}.usr-x86-64-verity.{}.raw", verity.simple()),
            format!("torngat_{NEW}.usr-x86-64-verity-sig.{}.raw", sig.simple()),
        ];
        let contents = [UKI.to_vec(), usr_bytes(), verity_bytes(), sig_bytes()];
        for (n, c) in names.iter().zip(contents) {
            std::fs::write(bundle.join(n), c).unwrap();
        }
        Self {
            _tmp: tmp,
            disk,
            bundle,
        }
    }

    /// The node's disk, with what the bundle's partitions must verify as.
    fn disk(&self, running: &str) -> FileDisk {
        let mut d = FileDisk::open(&self.disk, booted(running));
        d.good_usr = Some((usr_bytes(), verity_bytes()));
        d
    }
}

/// Answers of the controller, in order; the last is repeated.
struct Targets {
    answers: Vec<Result<Target, TargetError>>,
    calls: usize,
}

impl Targets {
    fn of(answers: Vec<Result<Target, TargetError>>) -> Self {
        Self { answers, calls: 0 }
    }

    fn named(version: &str) -> Result<Target, TargetError> {
        Ok(Target {
            version: Some(v(version)),
            generation: 7,
        })
    }

    fn exactly(version: &str) -> Self {
        Self::of(vec![Self::named(version)])
    }
}

impl TargetSource for Targets {
    async fn fetch(&mut self) -> Result<Target, TargetError> {
        let i = self.calls.min(self.answers.len() - 1);
        self.calls += 1;
        self.answers[i].clone()
    }
}

async fn run(
    disk: &mut FileDisk,
    bundle: &Path,
    targets: &mut Targets,
) -> Result<Outcome, StageError> {
    stage(disk, targets, bundle::load(bundle)?, &params()).await
}

async fn run_ok(w: &World) -> FileDisk {
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(s)) if s == v(NEW)), "{r:?}");
    d
}

/// What node status says, from the disk as it is (the same inputs `host::facts` reads from sysfs
/// and the boot partition).
fn status_of(d: &FileDisk, running: &str) -> HostUpdate {
    let table = d.peek_table();
    let parts: Vec<_> = table
        .iter()
        .map(|p| torngat_hostupdate::Partition {
            type_uuid: p.type_uuid,
            uuid: p.uuid,
            label: &p.label,
            size: p.size,
        })
        .collect();
    let slots = layout::slots(&parts, &d.booted.usrhash).unwrap();
    let running = v(running);
    let pending = d
        .peek_record()
        .and_then(|r| Record::parse(&r).ok())
        .and_then(|r| pending(&r, running, &slots, Some(&d.booted.boot_id)));
    let boot = Boot {
        trial: false,
        counted: false,
        blessed: false,
    };
    crate::host::last_update(Some(running), Some(slots), Some(boot), pending)
}

fn failed_interrupted() -> HostUpdate {
    HostUpdate::Failed {
        version: NEW.into(),
        reason: WRITE_INTERRUPTED.into(),
    }
}

/// What must hold after any run, finished or not: (a) a boot image of a version other than the
/// running one only for a slot that holds it complete, with the bytes that were verified;
/// (b) the booted slot and its boot image as they were; (c) the status tells the state.
fn invariants(before: &Snapshot, d: &FileDisk, what: &str) {
    let after = snapshot(d);
    // (a)
    for name in after.esp.keys() {
        // A file ending in `.efi` is a boot image, whatever else it is called: it must be one of
        // a complete slot. What a cut leaves of a write is a temporary file, which is not one.
        let Some((version, counter)) = parse_uki_name(name) else {
            assert!(!name.ends_with(".efi"), "{what}: {name} ends in .efi");
            assert!(
                name.starts_with(TEMP_PREFIX) && name.ends_with(".tmp"),
                "{what}: stray {name}"
            );
            continue;
        };
        if version == v(RUNNING) {
            continue;
        }
        let want = labels(&version.to_string());
        let slot = [1usize, 4]
            .into_iter()
            .find(|&i| (0..3).all(|k| after.table[i + k].label == want[k]))
            .unwrap_or_else(|| panic!("{what}: boot image {name} but no complete slot"));
        assert_eq!(slot, 4, "{what}: the booted slot");
        let expected: [Vec<u8>; 3] = if version == v(NEW) {
            assert_eq!(name, &format!("torngat_{NEW}+1.efi"), "{what}");
            assert_eq!(after.esp[name], UKI, "{what}: boot image bytes");
            assert_eq!(counter, state::Counter::Fresh);
            [usr_bytes(), verity_bytes(), sig_bytes()]
        } else {
            [3, 4, 5].map(|i| before.parts[i].clone())
        };
        assert_eq!(after.parts[3..], expected, "{what}: partitions of {name}");
    }
    // (b)
    assert_eq!(
        before.table[..4],
        after.table[..4],
        "{what}: booted slot's entries"
    );
    assert_eq!(before.table[7], after.table[7], "{what}");
    assert_eq!(
        before.parts[..3],
        after.parts[..3],
        "{what}: booted slot's partitions"
    );
    let running_uki = format!("torngat_{RUNNING}.efi");
    assert_eq!(before.esp[&running_uki], after.esp[&running_uki], "{what}");
    // (c)
    let has_boot_image = after.esp.contains_key(&format!("torngat_{NEW}+1.efi"));
    let record = after.record.as_deref().map(|r| Record::parse(r).unwrap());
    let want = match (&record, has_boot_image) {
        // Nothing happened, or the write was abandoned: with the previous version still in the
        // other slot the node shows what it always showed, that the running one was kept.
        (None, false) if after.table[4].label == labels(OLD)[0] => HostUpdate::Confirmed {
            version: RUNNING.into(),
        },
        (None, false) => HostUpdate::None,
        (Some(r), true) if r.installed => HostUpdate::Staged {
            version: NEW.into(),
        },
        // Installed is never said without the boot image; a boot image whose record was not
        // written again is shown as a write that did not finish (stage it again).
        (Some(r), has) => {
            assert!(!r.installed || has, "{what}: installed, with no boot image");
            failed_interrupted()
        }
        (None, true) => panic!("{what}: a boot image and no record"),
    };
    assert_eq!(status_of(d, RUNNING), want, "{what}");
}

#[tokio::test]
async fn the_sequence_on_an_empty_slot_and_on_the_previous_version() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let w = World::new(scenario);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(s)) if s == v(NEW)), "{r:?}");
        let after = snapshot(&d);
        // The slot holds the version, with the UUIDs of the signed root hash and of the file name.
        let hash = RootHash::from_hex(ROOT_HASH.trim_end()).unwrap();
        let (usr, verity) = hash.uuids();
        let want = labels(NEW);
        for k in 0..3 {
            assert_eq!(after.table[4 + k].label, want[k]);
            assert_eq!(
                after.parts[3 + k],
                [usr_bytes(), verity_bytes(), sig_bytes()][k]
            );
        }
        assert_eq!(after.table[4].uuid, usr);
        assert_eq!(after.table[5].uuid, verity);
        assert_eq!(after.table[6].uuid, Uuid::from_bytes([9; 16]));
        // The boot image, with its one try; the old one is gone.
        assert_eq!(after.esp[&format!("torngat_{NEW}+1.efi")], UKI);
        assert!(!after.esp.contains_key(&format!("torngat_{OLD}.efi")));
        assert_eq!(after.esp.len(), 2, "{:?}", after.esp.keys());
        // The record.
        let record = Record::parse(after.record.as_deref().unwrap()).unwrap();
        assert_eq!(
            (record.version, record.generation, record.time),
            (v(NEW), 7, when())
        );
        assert_eq!(
            status_of(&d, RUNNING),
            HostUpdate::Staged {
                version: NEW.into()
            }
        );
        invariants(&before, &d, "success");
        // The data was verified against exactly the root hash the boot image signs, once.
        assert_eq!(d.verified, [hash]);
        // Once the node has started since, the version was tried and is not the one that runs.
        let mut later = w.disk(RUNNING);
        later.booted.boot_id = LATER_BOOT.into();
        assert_eq!(
            status_of(&later, RUNNING),
            HostUpdate::Failed {
                version: NEW.into(),
                reason: crate::host::NOT_MARKED_GOOD.into()
            }
        );
    }
}

#[tokio::test]
async fn the_order_of_the_sequence() {
    let w = World::new(Scenario::ReplacesOlder);
    let d = run_ok(&w).await;
    // The record first; the old boot image before the labels; the labels before the writes; the
    // version's labels after the writes; the boot image last.
    assert_eq!(
        d.changes(),
        [
            "write_record",
            "remove_boot_image",
            "set_label",
            "set_label",
            "set_label",
            "write_partition",
            "write_partition",
            "write_partition",
            "set_uuid",
            "set_label",
            "set_uuid",
            "set_label",
            "set_uuid",
            "set_label",
            "install_boot_image",
            "write_record"
        ]
    );
    // The lock is the first call; the preflight and the clean-up come before the record.
    assert_eq!(d.log[0], "lock");
    let at = |name: &str| d.log.iter().position(|n| n == name).unwrap();
    assert!(at("preflight") < at("clean_temps"));
    assert!(at("clean_temps") < at("write_record"));
    // And the read-back sits between the writes and the labels.
    assert!(at("write_partition") < at("verify_usr"));
    assert!(at("verify_usr") < at("partition_matches"));
    assert!(
        d.log.iter().rposition(|n| n == "partition_matches")
            < d.log.iter().position(|n| n == "set_uuid")
    );
}

/// A failure at, or a power cut during, every call of the sequence.
async fn every_boundary(scenario: Scenario) {
    let probe_world = World::new(scenario);
    let mut probe = probe_world.disk(RUNNING);
    run(&mut probe, &probe_world.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let (golden, total) = (snapshot(&probe), probe.calls());
    assert!(total >= 20, "{total} calls");
    for k in 1..=total {
        for cut in [false, true] {
            let what = format!(
                "{scenario:?}, {} at call {k}",
                if cut { "power cut" } else { "failure" }
            );
            let w = World::new(scenario);
            let before = snapshot(&w.disk(RUNNING));
            let mut d = w.disk(RUNNING);
            d.faults = if cut {
                testdisk::Faults {
                    cut_at: Some(k),
                    ..Default::default()
                }
            } else {
                testdisk::Faults {
                    fail_at: Some(k),
                    ..Default::default()
                }
            };
            let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
            assert!(r.is_err(), "{what}: {r:?}");
            invariants(&before, &d, &what);
            // After a failure or a reboot, a new run works and reaches the same state.
            let mut again = w.disk(RUNNING);
            let r = run(&mut again, &w.bundle, &mut Targets::exactly(NEW)).await;
            assert!(
                matches!(r, Ok(Outcome::Staged(_))),
                "{what}: second run {r:?}"
            );
            invariants(&before, &again, &format!("{what}, second run"));
            assert_eq!(snapshot(&again), golden, "{what}: second run");
        }
    }
}

#[tokio::test]
async fn every_call_fails_or_is_cut_on_an_empty_slot() {
    every_boundary(Scenario::Empty).await;
}

#[tokio::test]
async fn every_call_fails_or_is_cut_over_the_previous_version() {
    every_boundary(Scenario::ReplacesOlder).await;
}

#[tokio::test]
async fn states_at_the_main_boundaries() {
    let w = World::new(Scenario::ReplacesOlder);
    let mut clean = w.disk(RUNNING);
    run(&mut clean, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let at = |name: &str| clean.log.iter().position(|n| n == name).unwrap() + 1;
    let case = |k: usize, record: bool, image: bool| (k, record, image);
    for (k, record, boot_image) in [
        // Before the record: nothing happened.
        case(at("write_record"), false, false),
        // After it, a slot still intact or emptied: a write that did not finish.
        case(at("remove_boot_image"), true, false),
        case(at("write_partition"), true, false),
        case(at("verify_usr"), true, false),
        case(at("install_boot_image"), true, false),
        // The boot image is there, the record does not say so yet.
        case(
            clean.log.iter().rposition(|n| n == "write_record").unwrap() + 1,
            true,
            true,
        ),
    ] {
        let w = World::new(Scenario::ReplacesOlder);
        let mut d = w.disk(RUNNING);
        d.faults.cut_at = Some(k);
        run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
            .await
            .unwrap_err();
        assert_eq!(d.peek_record().is_some(), record, "call {k}");
        assert_eq!(
            d.peek_boot_images()
                .contains(&format!("torngat_{NEW}+1.efi")),
            boot_image,
            "call {k}"
        );
        let want = if record {
            failed_interrupted()
        } else {
            // The previous version is still in the other slot.
            HostUpdate::Confirmed {
                version: RUNNING.into(),
            }
        };
        assert_eq!(status_of(&d, RUNNING), want, "call {k}");
    }
}

#[tokio::test]
async fn a_write_that_does_not_read_back_installs_nothing() {
    // The data, the hash and the signature partition each written wrong.
    for (n, why) in [(1, "data"), (2, "hash"), (3, "signature")] {
        let w = World::new(Scenario::ReplacesOlder);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        d.faults.corrupt_write = Some(n);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(r.is_err(), "{why}: {r:?}");
        assert!(
            !d.peek_boot_images().iter().any(|n| n.contains(NEW)),
            "{why}"
        );
        invariants(&before, &d, why);
        assert_eq!(status_of(&d, RUNNING), failed_interrupted(), "{why}");
        // And again, from there.
        run_again(&w).await;
    }
}

/// The root hash `veritysetup verify` is given is the signed one: the test disk compares it with
/// the fixture's, so a stage that passed another would fail here, and so does a disk whose hash
/// tree has another root.
#[tokio::test]
async fn the_data_is_verified_against_the_signed_root_hash() {
    let signed = RootHash::from_hex(ROOT_HASH.trim_end()).unwrap();
    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    d.good_root = Some(signed);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    assert_eq!(d.verified, [signed]);

    // The written hash tree is not the signed one: verification fails, nothing is installed.
    let other = RootHash::from_hex(&"11".repeat(32)).unwrap();
    assert_ne!(other, signed);
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.good_root = Some(other);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Err(StageError::Disk(_))), "{r:?}");
    assert_eq!(d.verified, [signed]);
    assert!(!d.log.iter().any(|n| n == "install_boot_image"));
    invariants(&before, &d, "another root hash");
    assert_eq!(status_of(&d, RUNNING), failed_interrupted());
}

async fn run_again(w: &World) {
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
}

/// Nothing was changed: not a label, not a byte, not the record.
fn untouched(d: &FileDisk, before: &Snapshot) {
    assert_eq!(d.changes(), Vec::<&str>::new());
    assert_eq!(&snapshot(d), before);
}

#[tokio::test]
async fn the_target_is_asked_before_anything_is_written() {
    let cases: Vec<(Vec<Result<Target, TargetError>>, &str)> = vec![
        (
            vec![Err(TargetError::Failed("unreachable".into()))],
            "unreachable",
        ),
        (vec![Err(TargetError::Unimplemented)], "an old controller"),
        (
            vec![Ok(Target {
                version: None,
                generation: 3,
            })],
            "no target",
        ),
        (vec![Targets::named("2026.3.0")], "another version"),
        (vec![Targets::named("2026.1.0")], "the running version"),
    ];
    for (answers, what) in cases {
        let w = World::new(Scenario::ReplacesOlder);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        let r = run(&mut d, &w.bundle, &mut Targets::of(answers)).await;
        match (what, &r) {
            ("unreachable", Err(StageError::Target(TargetError::Failed(_))))
            | ("an old controller", Err(StageError::Target(TargetError::Unimplemented)))
            | ("no target", Err(StageError::NoTarget)) => {}
            ("another version" | "the running version", Err(StageError::NotTarget { .. })) => {}
            _ => panic!("{what}: {r:?}"),
        }
        untouched(&d, &before);
    }
}

#[tokio::test]
async fn a_target_that_changes_during_the_write_abandons_it() {
    let answers = |second: Result<Target, TargetError>| vec![Targets::named(NEW), second];
    for (second, what) in [
        (Targets::named("2026.3.0"), "another version"),
        (
            Ok(Target {
                version: None,
                generation: 8,
            }),
            "cleared",
        ),
        (Err(TargetError::Failed("gone".into())), "unreachable"),
        (Err(TargetError::Unimplemented), "unimplemented"),
    ] {
        let w = World::new(Scenario::ReplacesOlder);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        let r = run(&mut d, &w.bundle, &mut Targets::of(answers(second))).await;
        assert!(
            matches!(r, Err(StageError::TargetChanged(_))),
            "{what}: {r:?}"
        );
        // No record, no boot image for the new version, the slot is empty.
        let after = snapshot(&d);
        assert_eq!(after.record, None, "{what}");
        assert!(!after.esp.keys().any(|n| n.contains(NEW)), "{what}");
        assert!(
            (4..7).all(|i| after.table[i].label == layout::EMPTY),
            "{what}"
        );
        invariants(&before, &d, what);
        assert_eq!(status_of(&d, RUNNING), HostUpdate::None, "{what}");
        run_again(&w).await;
    }
    // The same version again, with another generation: it goes on.
    let w = World::new(Scenario::Empty);
    let mut d = w.disk(RUNNING);
    let again = Ok(Target {
        version: Some(v(NEW)),
        generation: 9,
    });
    let r = run(&mut d, &w.bundle, &mut Targets::of(answers(again))).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
    // The record keeps the generation the target was read at first.
    assert_eq!(
        Record::parse(&d.peek_record().unwrap()).unwrap().generation,
        7
    );
}

#[tokio::test]
async fn a_bundle_that_does_not_pass_the_checks_writes_nothing() {
    // A changed byte in the boot image: the signature does not verify.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let uki = w.bundle.join(format!("torngat_{NEW}.efi"));
    let mut bytes = std::fs::read(&uki).unwrap();
    let last = bytes.len() / 2;
    bytes[last] ^= 1;
    std::fs::write(&uki, bytes).unwrap();
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Err(StageError::Refused(_))), "{r:?}");
    untouched(&d, &before);

    // Another PCR policy key than the one this node booted with.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.booted.pcr_public_key = PCR_OTHER.to_vec();
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(
        matches!(r, Err(StageError::Refused(Refusal::PcrKeyMismatch))),
        "{r:?}"
    );
    untouched(&d, &before);

    // Another image certificate than the node's: the signer is not trusted.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.booted.certificate =
        include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-dev.crt").to_vec();
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Err(StageError::Refused(_))), "{r:?}");
    untouched(&d, &before);

    // A partition file of another size than a slot's.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let verity = std::fs::read_dir(&w.bundle)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_str().unwrap().contains("usr-x86-64-verity."))
        .unwrap();
    std::fs::write(verity, vec![0; 100]).unwrap();
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Err(StageError::Bundle(_))), "{r:?}");
    untouched(&d, &before);
}

#[tokio::test]
async fn a_version_that_is_not_newer_than_the_running_one_writes_nothing() {
    // The running version: "already running", success, nothing written.
    let w = World::with(NEW, Slot::A, &["_empty"; 3].map(String::from));
    let before = snapshot(&w.disk(NEW));
    let mut d = w.disk(NEW);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(
        matches!(r, Ok(Outcome::AlreadyRunning(x)) if x == v(NEW)),
        "{r:?}"
    );
    untouched(&d, &before);
    // An older one: refused, whatever the controller says.
    let w = World::with("2026.3.0", Slot::A, &["_empty"; 3].map(String::from));
    let before = snapshot(&w.disk("2026.3.0"));
    let mut d = w.disk("2026.3.0");
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(
        matches!(r, Err(StageError::Older { bundle, running }) if bundle == v(NEW) && running == v("2026.3.0")),
        "{r:?}"
    );
    untouched(&d, &before);
}

#[tokio::test]
async fn an_old_record_does_not_stop_a_new_stage() {
    // A record of another version, left by an earlier write: this one replaces it.
    let w = World::new(Scenario::Empty);
    let d = w.disk(RUNNING);
    d.put_record(&record_of("2026.9.0", false).to_bytes());
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
}

/// What the other slot may hold. `record`: the version of the record of a write that was under
/// way, if there is one.
struct Case {
    what: &'static str,
    labels: [&'static str; 3],
    record: Option<&'static str>,
    ok: bool,
}

#[tokio::test]
async fn the_slot_rule_for_every_kind_of_content() {
    let case = |what, labels, record: bool, ok| Case {
        what,
        labels,
        record: record.then_some("2026.2.0"),
        ok,
    };
    let with_record = |what, labels, record, ok| Case {
        what,
        labels,
        record: Some(record),
        ok,
    };
    let cases = [
        case("empty", ["_empty"; 3], false, true),
        case(
            "the previous version",
            [
                "torngat_2025.12.3",
                "torngat_2025.12.3_verity",
                "torngat_2025.12.3_verity_sig",
            ],
            false,
            true,
        ),
        case(
            "a newer version, staged or failed",
            [
                "torngat_2026.3.0",
                "torngat_2026.3.0_verity",
                "torngat_2026.3.0_verity_sig",
            ],
            false,
            true,
        ),
        case(
            "the bundle's version again",
            [
                "torngat_2026.2.0",
                "torngat_2026.2.0_verity",
                "torngat_2026.2.0_verity_sig",
            ],
            false,
            true,
        ),
        case(
            "the running version",
            [
                "torngat_2026.1.0",
                "torngat_2026.1.0_verity",
                "torngat_2026.1.0_verity_sig",
            ],
            false,
            false,
        ),
        case(
            "half emptied, no record",
            [
                "_empty",
                "torngat_2025.12.3_verity",
                "torngat_2025.12.3_verity_sig",
            ],
            false,
            false,
        ),
        case(
            "half emptied, a record",
            [
                "_empty",
                "torngat_2025.12.3_verity",
                "torngat_2025.12.3_verity_sig",
            ],
            true,
            true,
        ),
        case(
            "half labelled, a record",
            ["torngat_2026.2.0", "_empty", "_empty"],
            true,
            true,
        ),
        case(
            "half labelled, no record",
            ["torngat_2026.2.0", "_empty", "_empty"],
            false,
            false,
        ),
        case(
            "two versions, a record",
            ["torngat_2025.12.3", "torngat_2026.3.0_verity", "_empty"],
            true,
            false,
        ),
        case(
            "labels not in the forms",
            [
                "torngat_2025.12.3",
                "torngat_2025.12.3",
                "torngat_2025.12.3_verity_sig",
            ],
            true,
            false,
        ),
        case(
            "not a version",
            ["torngat_x", "torngat_x_verity", "torngat_x_verity_sig"],
            true,
            false,
        ),
        case(
            "another name",
            ["data", "data_verity", "data_verity_sig"],
            true,
            false,
        ),
        case("no label", ["", "", ""], true, false),
        // The record unlocks a half-written slot only when it names the version the remaining
        // labels name, or the version being staged.
        with_record(
            "half emptied, the record names the labels' version",
            [
                "_empty",
                "torngat_2025.12.3_verity",
                "torngat_2025.12.3_verity_sig",
            ],
            "2025.12.3",
            true,
        ),
        with_record(
            "half emptied, a stale record of another version",
            [
                "_empty",
                "torngat_2025.12.3_verity",
                "torngat_2025.12.3_verity_sig",
            ],
            "2026.9.0",
            false,
        ),
        with_record(
            "half labelled, a stale record of another version",
            ["torngat_2026.3.0", "_empty", "_empty"],
            "2026.9.0",
            false,
        ),
        // A half-written slot whose labels name the running version is never accepted: the
        // boot image that would be removed first is the one this node booted from.
        case(
            "half emptied, the labels name the running version, a record",
            [
                "_empty",
                "torngat_2026.1.0_verity",
                "torngat_2026.1.0_verity_sig",
            ],
            true,
            false,
        ),
        with_record(
            "half emptied, the labels and the record name the running version",
            [
                "_empty",
                "torngat_2026.1.0_verity",
                "torngat_2026.1.0_verity_sig",
            ],
            "2026.1.0",
            false,
        ),
        case(
            "half labelled, the label names the running version, a record",
            ["torngat_2026.1.0", "_empty", "_empty"],
            true,
            false,
        ),
        case(
            "a version of the wrong form",
            [
                "torngat_2026.02.0",
                "torngat_2026.02.0_verity",
                "torngat_2026.02.0_verity_sig",
            ],
            false,
            false,
        ),
    ];
    for c in cases {
        let w = World::with(RUNNING, Slot::A, &c.labels.map(String::from));
        let d = w.disk(RUNNING);
        if let Some(version) = c.record {
            d.put_record(&record_of(version, false).to_bytes());
        }
        let before = snapshot(&d);
        let mut d = d;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        if c.ok {
            assert!(matches!(r, Ok(Outcome::Staged(_))), "{}: {r:?}", c.what);
            let after = snapshot(&d);
            assert_eq!(after.parts[..3], before.parts[..3], "{}", c.what);
            assert!(
                after.esp.contains_key(&format!("torngat_{NEW}+1.efi")),
                "{}",
                c.what
            );
        } else {
            assert!(
                matches!(r, Err(StageError::Slot(_) | StageError::Refused(_))),
                "{}: {r:?}",
                c.what
            );
            assert_eq!(d.changes(), Vec::<&str>::new(), "{}", c.what);
            assert_eq!(snapshot(&d), before, "{}", c.what);
            // Nothing was removed: the running version's boot image least of all.
            assert!(
                d.peek_boot_images()
                    .contains(&format!("torngat_{RUNNING}.efi")),
                "{}",
                c.what
            );
        }
    }
}

/// Whatever a caller says, the boot image of the running version is not removed.
#[test]
fn a_boot_image_of_the_running_version_is_never_removed() {
    let w = World::new(Scenario::Empty);
    let mut d = w.disk(RUNNING);
    let names = d.peek_boot_images();
    assert!(names.contains(&format!("torngat_{RUNNING}.efi")));
    assert!(remove_boot_images(&mut d, &names, v(RUNNING), v(RUNNING)).is_err());
    assert_eq!(d.changes(), Vec::<&str>::new());
    assert_eq!(d.peek_boot_images(), names);
    // Another version's are removed.
    d.put_boot_image(&format!("torngat_{OLD}.efi"), b"x");
    let names = d.peek_boot_images();
    remove_boot_images(&mut d, &names, v(RUNNING), v(OLD)).unwrap();
    assert!(!d.peek_boot_images().iter().any(|n| n.contains(OLD)));
}

#[tokio::test]
async fn the_booted_slot_must_be_the_running_image() {
    // Its labels do not name the running version, or it is empty, or the disk is not layout 1,
    // or both slots hold the booted image's UUIDs.
    type Change = fn(&FileDisk);
    let kinds: [(&str, Change); 5] = [
        ("booted slot of another version", |d| {
            for (i, l) in labels("2026.1.1").iter().enumerate() {
                d.set_entry(i + 1, Some(l), None);
            }
        }),
        ("booted slot empty", |d| {
            for i in 1..=3 {
                d.set_entry(i, Some("_empty"), None);
            }
        }),
        ("seven partitions", |d| d.remove_entry(7)),
        ("both slots claim to be booted", |d| {
            let uuid = d.peek_table()[1].uuid;
            d.set_entry(4, None, Some(uuid));
        }),
        ("the booted image is in no slot", |d| {
            d.set_entry(1, None, Some(Uuid::from_bytes([0x77; 16])));
        }),
    ];
    for (what, change) in kinds {
        let w = World::new(Scenario::Empty);
        change(&w.disk(RUNNING));
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(r.is_err(), "{what}: {r:?}");
        untouched(&d, &before);
    }
}

#[tokio::test]
async fn the_target_slot_is_never_the_booted_one() {
    // The node booted from slot B: the bundle goes to slot A, and B stays as it was.
    let w = World::with(RUNNING, Slot::B, &["_empty"; 3].map(String::from));
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
    let after = snapshot(&d);
    assert_eq!(after.parts[3..], before.parts[3..], "the booted slot B");
    assert_eq!(
        after.table[4..],
        before.table[4..],
        "the booted slot B's entries"
    );
    assert_eq!(
        after.parts[..3],
        [usr_bytes(), verity_bytes(), sig_bytes()],
        "the other slot A"
    );
    assert_eq!(
        after.table[1..4]
            .iter()
            .map(|p| p.label.clone())
            .collect::<Vec<_>>(),
        labels(NEW)
    );
    // The same on slot A booted: the other slot's bytes are what was written.
    let w = World::new(Scenario::Empty);
    let before = snapshot(&w.disk(RUNNING));
    let d = run_ok(&w).await;
    let after = snapshot(&d);
    assert_eq!(after.parts[..3], before.parts[..3]);
    assert_ne!(after.parts[3..], before.parts[3..]);
}

#[tokio::test]
async fn slots_that_change_places_while_checking_stop_before_any_write() {
    // The booted halves move to the other slot after the check (the table as the second look
    // sees it): nothing is written, to either slot's partitions.
    for from in [2, 3] {
        let w = World::new(Scenario::ReplacesOlder);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        d.faults.swap_from = Some(from);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Err(StageError::Slot(_))), "{from}: {r:?}");
        assert!(!d.log.iter().any(|n| n == "write_partition"), "{from}");
        assert_eq!(snapshot(&d).parts, before.parts, "{from}");
    }
}

#[tokio::test]
async fn an_unknown_record_format_is_refused() {
    let w = World::new(Scenario::Empty);
    let d = w.disk(RUNNING);
    d.put_record(
        br#"{"format":2,"version":"2026.2.0","generation":1,"time":"2026-12-02T10:00:00Z"}"#,
    );
    let before = snapshot(&d);
    let mut d = d;
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(
        matches!(r, Err(StageError::Record(RecordError::UnknownFormat(2)))),
        "{r:?}"
    );
    untouched(&d, &before);
}

/// The test stop of `host-update.sh` scenario 12 is asked only while the running kernel's command
/// line has the switch, as a whole word; then the variable names the point, and a name that is no
/// point is refused rather than ignored.
#[test]
fn a_test_stop_is_asked_only_with_the_switch_on_the_command_line() {
    let on = format!("root=/dev/mapper/root {STOP_SWITCH} panic=30");
    let asked = |line: &str, name: Option<&str>| {
        StopPoint::asked(line.as_bytes(), name.map(std::ffi::OsStr::new)).unwrap()
    };
    for p in [StopPoint::Rename, StopPoint::Fsync1, StopPoint::Fsync2] {
        assert_eq!(asked(&on, Some(p.name())), Some(p));
        assert_eq!(asked(&format!("{STOP_SWITCH}\n"), Some(p.name())), Some(p));
    }
    assert_eq!(asked(&on, None), None);
    for off in [
        "root=/dev/mapper/root panic=30",
        "root=/dev/mapper/root torngat.test.stage-stop=1",
        "root=/dev/mapper/root rd.torngat.test.stage-stop",
        "root=/dev/mapper/root torngat.test.stage-stopx",
    ] {
        assert_eq!(asked(off, Some("rename")), None, "{off}");
    }
    for bad in ["", "RENAME", "fsync3", "rename "] {
        assert!(
            StopPoint::asked(on.as_bytes(), Some(std::ffi::OsStr::new(bad))).is_err(),
            "{bad:?}"
        );
    }
    // Not UTF-8: refused, not taken for no value.
    use std::os::unix::ffi::OsStrExt;
    assert!(
        StopPoint::asked(
            on.as_bytes(),
            Some(std::ffi::OsStr::from_bytes(b"ren\xffame"))
        )
        .is_err()
    );
}

/// Only `stage` reads the test stop: a bad value of the variable fails `stage` before anything is
/// written, and never `cancel`.
#[tokio::test]
async fn only_stage_reads_the_test_stop() {
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.bad_test_stop = true;
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Err(StageError::Disk(_))), "{r:?}");
    untouched(&d, &before);
    drop(d);
    run_ok(&w).await;
    let mut d = w.disk(RUNNING);
    d.bad_test_stop = true;
    assert_eq!(cancel(&mut d).unwrap(), v(NEW));
    assert_cancelled(&d, &before, "a bad test stop");
    assert!(!d.test_stop_read, "cancel read the test stop");
}

/// A release image never stops for a test: the stop asked for is dropped unless the node's own
/// image certificate is a development one, and a whole `stage` runs on the release fixtures with
/// a stop asked.
#[tokio::test]
async fn a_release_image_never_stops_for_a_test() {
    let release = ImageCertificate::from_pem(IMAGE_CRT).unwrap();
    let dev = ImageCertificate::from_pem(include_bytes!(
        "../../../hostupdate/tests/vectors-add-only/l1-dev.crt"
    ))
    .unwrap();
    for p in [StopPoint::Rename, StopPoint::Fsync1, StopPoint::Fsync2] {
        assert_eq!(test_stop(Some(p), &release), None);
        assert_eq!(test_stop(Some(p), &dev), Some(p));
    }
    assert_eq!(test_stop(None, &dev), None);

    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    d.test_stop = Some(StopPoint::Rename);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(s)) if s == v(NEW)), "{r:?}");
    assert_eq!(d.stops, [None]);
}

/// A development image does stop: a whole `stage` on a bundle signed by the development
/// certificate, on a node whose own certificate is that one, installs its boot image with the
/// stop asked for (the call site passes it through [`test_stop`]).
#[tokio::test]
async fn a_development_image_stops_where_asked() {
    let w = World::new(Scenario::ReplacesOlder);
    for e in std::fs::read_dir(&w.bundle).unwrap() {
        let p = e.unwrap().path();
        let n = p.file_name().unwrap().to_str().unwrap().to_owned();
        if n.ends_with(".efi") {
            std::fs::write(
                &p,
                include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-uki-dev-signer.efi"),
            )
            .unwrap();
        } else if n.contains("usr-x86-64-verity-sig.") {
            let mut sig =
                include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-verity-sig-dev.json")
                    .to_vec();
            sig.resize(VERITY_SIG_SIZE, 0);
            std::fs::write(&p, sig).unwrap();
        }
    }
    let mut d = w.disk(RUNNING);
    d.booted.certificate =
        include_bytes!("../../../hostupdate/tests/vectors-add-only/l1-dev.crt").to_vec();
    d.test_stop = Some(StopPoint::Rename);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(s)) if s == v(NEW)), "{r:?}");
    assert_eq!(d.stops, [Some(StopPoint::Rename)]);
}

#[test]
fn only_root_may_run_it() {
    assert!(matches!(root_only(false), Err(StageError::NotRoot)));
    assert!(root_only(true).is_ok());
}

/// What a cancelled stage leaves: no record, no boot image and no temporary file of `NEW`, the
/// other slot empty, and the booted slot, its boot image and the node status as they were.
fn assert_cancelled(d: &FileDisk, before: &Snapshot, what: &str) {
    let after = snapshot(d);
    assert_eq!(after.record, None, "{what}");
    assert!(
        !after.esp.keys().any(|n| n.contains(NEW)),
        "{what}: {:?}",
        after.esp.keys()
    );
    assert!(
        (4..7).all(|i| after.table[i].label == layout::EMPTY),
        "{what}"
    );
    assert_eq!(after.parts[..3], before.parts[..3], "{what}");
    assert_eq!(after.table[..4], before.table[..4], "{what}");
    let running_uki = format!("torngat_{RUNNING}.efi");
    assert_eq!(after.esp[&running_uki], RUNNING_UKI, "{what}");
    assert_eq!(status_of(d, RUNNING), HostUpdate::None, "{what}");
}

#[tokio::test]
async fn cancel_in_each_state() {
    // Nothing staged.
    let w = World::new(Scenario::Empty);
    let mut d = w.disk(RUNNING);
    assert!(matches!(cancel(&mut d), Err(StageError::NothingStaged)));

    // Staged and not booted: the boot image goes, the slot is empty, the record is deleted; the
    // booted slot is as it was; and it can be staged again.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    run_ok(&w).await;
    let mut d = w.disk(RUNNING);
    assert_eq!(cancel(&mut d).unwrap(), v(NEW));
    assert_cancelled(&d, &before, "staged");
    run_again(&w).await;

    // The machine started since: the version was tried and not kept, refused.
    let w = World::new(Scenario::Empty);
    run_ok(&w).await;
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.booted.boot_id = LATER_BOOT.into();
    assert!(matches!(cancel(&mut d), Err(StageError::CannotCancel(_))));
    assert_eq!(d.changes(), Vec::<&str>::new());
    assert_eq!(snapshot(&d), before);

    // A write that did not finish, however far it got: cleaned. Here an empty slot with a record
    // that does not say the boot image is installed, and a record that says so with no boot image.
    for installed in [false, true] {
        let w = World::new(Scenario::Empty);
        let before = snapshot(&w.disk(RUNNING));
        let d = w.disk(RUNNING);
        d.put_record(&record_of(NEW, installed).to_bytes());
        let mut d = d;
        assert_eq!(cancel(&mut d).unwrap(), v(NEW), "{installed}");
        assert_cancelled(&d, &before, "an empty slot and a record");
    }

    // The slot still holds the previous version complete (the write had not reached it): it
    // stays, with its boot image; only the record goes.
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let d = w.disk(RUNNING);
    d.put_record(&record_of(NEW, false).to_bytes());
    let mut d = d;
    assert_eq!(cancel(&mut d).unwrap(), v(NEW));
    let after = snapshot(&d);
    assert_eq!(after.record, None);
    assert_eq!(after.table, before.table);
    assert_eq!(after.parts, before.parts);
    assert_eq!(after.esp, before.esp);

    // The record of the version that runs, or of an older one: refused.
    for version in [RUNNING, "2025.9.0"] {
        let w = World::new(Scenario::ReplacesOlder);
        let d = w.disk(RUNNING);
        d.put_record(&record_of(version, false).to_bytes());
        let before = snapshot(&d);
        let mut d = d;
        assert!(
            matches!(cancel(&mut d), Err(StageError::CannotCancel(_))),
            "{version}"
        );
        assert_eq!(snapshot(&d), before, "{version}");
    }

    // The other slot holds the running version, whole or in part: refused, nothing removed.
    for other in [
        labels(RUNNING),
        [
            "_empty".into(),
            format!("torngat_{RUNNING}_verity"),
            format!("torngat_{RUNNING}_verity_sig"),
        ],
    ] {
        let w = World::with(RUNNING, Slot::A, &other);
        let d = w.disk(RUNNING);
        d.put_record(&record_of(NEW, false).to_bytes());
        let before = snapshot(&d);
        let mut d = d;
        assert!(matches!(cancel(&mut d), Err(StageError::CannotCancel(_))));
        assert_eq!(d.changes(), Vec::<&str>::new());
        assert_eq!(snapshot(&d), before);
    }

    // A record of a format that is not known.
    let w = World::new(Scenario::Empty);
    let d = w.disk(RUNNING);
    d.put_record(br#"{"format":9}"#);
    let mut d = d;
    assert!(matches!(
        cancel(&mut d),
        Err(StageError::Record(RecordError::UnknownFormat(9)))
    ));
}

#[tokio::test]
async fn cancel_is_cut_at_every_call_and_can_be_run_again() {
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    run_ok(&w).await;
    let mut probe = w.disk(RUNNING);
    cancel(&mut probe).unwrap();
    let total = probe.calls();
    for k in 1..=total {
        for cut in [false, true] {
            let what = format!(
                "cancel, {} at call {k}",
                if cut { "cut" } else { "failure" }
            );
            let w = World::new(Scenario::ReplacesOlder);
            run_ok(&w).await;
            let staged = snapshot(&w.disk(RUNNING));
            let mut d = w.disk(RUNNING);
            if cut {
                d.faults.cut_at = Some(k);
            } else {
                d.faults.fail_at = Some(k);
            }
            cancel(&mut d).unwrap_err();
            let after = snapshot(&d);
            assert_eq!(after.parts[..3], staged.parts[..3], "{what}");
            assert_eq!(
                after.esp[&format!("torngat_{RUNNING}.efi")],
                RUNNING_UKI,
                "{what}"
            );
            // No boot image for a slot that was emptied.
            if after.esp.contains_key(&format!("torngat_{NEW}+1.efi")) {
                assert!(
                    (4..7).all(|i| after.table[i].label != layout::EMPTY),
                    "{what}"
                );
            }
            // The record goes last: it is still there, and cancel, run again in the same boot
            // (after an error or Ctrl-C), reaches the cancelled state.
            assert!(after.record.is_some(), "{what}");
            let mut again = w.disk(RUNNING);
            assert_eq!(cancel(&mut again).unwrap(), v(NEW), "{what}");
            assert_cancelled(&again, &before, &what);
            // And a stage works from there.
            run_again(&w).await;
        }
    }
}

/// A cut or a failure at every call of a stage, then `cancel` in the same boot (a process that
/// ended, not a power cut; `cancel_after_a_power_cut_*` covers the reboot): wherever the record exists it works, and nothing of the new version remains; the
/// previous version stays when the write had not reached it.
#[tokio::test]
async fn cancel_cleans_what_a_stage_left_at_every_call() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let probe_world = World::new(scenario);
        let mut probe = probe_world.disk(RUNNING);
        run(&mut probe, &probe_world.bundle, &mut Targets::exactly(NEW))
            .await
            .unwrap();
        for k in 1..=probe.calls() {
            for cut in [false, true] {
                let what = format!(
                    "{scenario:?}, {} at call {k}",
                    if cut { "cut" } else { "failure" }
                );
                let w = World::new(scenario);
                let before = snapshot(&w.disk(RUNNING));
                let mut d = w.disk(RUNNING);
                if cut {
                    d.faults.cut_at = Some(k);
                } else {
                    d.faults.fail_at = Some(k);
                }
                run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
                    .await
                    .unwrap_err();
                let mut after_reboot = w.disk(RUNNING);
                if d.peek_record().is_none() {
                    assert!(matches!(
                        cancel(&mut after_reboot),
                        Err(StageError::NothingStaged)
                    ));
                    continue;
                }
                assert_eq!(cancel(&mut after_reboot).unwrap(), v(NEW), "{what}");
                let after = snapshot(&after_reboot);
                assert_eq!(after.record, None, "{what}");
                assert!(!after.esp.keys().any(|n| n.contains(NEW)), "{what}");
                invariants(&before, &after_reboot, &what);
                // Either emptied, or the previous version complete.
                let emptied = (4..7).all(|i| after.table[i].label == layout::EMPTY);
                let previous = (0..3).all(|k| after.table[4 + k].label == labels(OLD)[k]);
                assert!(emptied || previous, "{what}: {:?}", after.table);
            }
        }
    }
}

/// The two states that matter most: the boot image installed and the record not yet marked so
/// (the cut that leaves a boot image for a version that is not "staged"), and a boot image cut
/// half way.
#[tokio::test]
async fn cancel_after_a_cut_around_the_boot_image() {
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut clean = w.disk(RUNNING);
    run(&mut clean, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let last_record = clean.log.iter().rposition(|n| n == "write_record").unwrap() + 1;
    let install = clean
        .log
        .iter()
        .position(|n| n == "install_boot_image")
        .unwrap()
        + 1;
    for (k, boot_image_present) in [(last_record, true), (install, false)] {
        let w = World::new(Scenario::ReplacesOlder);
        let mut d = w.disk(RUNNING);
        d.faults.cut_at = Some(k);
        run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
            .await
            .unwrap_err();
        // The boot image is there (a name ending in .efi) before the record says so, or only a
        // truncated temporary file is.
        let names = d.peek_boot_images();
        assert_eq!(
            names.contains(&format!("torngat_{NEW}+1.efi")),
            boot_image_present,
            "{names:?}"
        );
        let record = Record::parse(&d.peek_record().unwrap()).unwrap();
        assert!(!record.installed);
        // The process ended, the machine did not restart: the same boot id.
        let mut again = w.disk(RUNNING);
        assert_eq!(cancel(&mut again).unwrap(), v(NEW));
        assert_cancelled(&again, &before, &format!("cut at call {k}"));
    }
}

/// A process started by another thread holds a copy of every descriptor until its `exec`: the
/// lock is released all the same when a command ends (`unlock`) or its disk is dropped.
#[test]
fn the_lock_is_released_while_a_copy_of_its_descriptor_is_open() {
    let w = World::new(Scenario::Empty);
    for release in ["unlock", "drop"] {
        let mut d = w.disk(RUNNING);
        assert!(d.lock().unwrap());
        let copy = d.copy_of_lock();
        if release == "unlock" {
            d.unlock();
        } else {
            drop(d);
        }
        assert!(w.disk(RUNNING).lock().unwrap(), "{release}");
        drop(copy);
    }
}

#[tokio::test]
async fn two_commands_do_not_run_at_once() {
    let w = World::new(Scenario::ReplacesOlder);
    let staged = World::new(Scenario::ReplacesOlder);
    run_ok(&staged).await;
    for (what, world) in [("stage", &w), ("cancel", &staged)] {
        let before = snapshot(&world.disk(RUNNING));
        // Another command holds the lock.
        let mut other = world.disk(RUNNING);
        assert!(other.lock().unwrap());
        let mut d = world.disk(RUNNING);
        let busy = if what == "stage" {
            run(&mut d, &world.bundle, &mut Targets::exactly(NEW))
                .await
                .map(|_| ())
        } else {
            cancel(&mut d).map(|_| ())
        };
        let Err(e) = busy else {
            panic!("{what} ran while the lock was held");
        };
        assert!(matches!(e, StageError::Busy), "{what}: {e:?}");
        assert_eq!(e.to_string(), "another host-update command is running");
        untouched(&d, &before);
        // Released: it runs.
        drop(other);
        let mut d = world.disk(RUNNING);
        if what == "stage" {
            run(&mut d, &world.bundle, &mut Targets::exactly(NEW))
                .await
                .unwrap();
        } else {
            cancel(&mut d).unwrap();
        }
    }
}

/// A failure of the preflight (a partition's device node does not resolve, the boot partition is
/// not writable) leaves the disk exactly as it was: no record, no removal, no label.
#[tokio::test]
async fn nothing_is_written_when_the_preflight_fails() {
    // Stage.
    let w = World::new(Scenario::ReplacesOlder);
    let mut probe = w.disk(RUNNING);
    run(&mut probe, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let at = |name: &str| probe.log.iter().position(|n| n == name).unwrap() + 1;
    // Before the record, before every removal.
    assert!(at("preflight") < at("write_record"));
    assert!(at("preflight") < at("remove_boot_image"));
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.faults.fail_at = Some(at("preflight"));
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(
        matches!(&r, Err(StageError::Disk(e)) if e.0.contains("preflight")),
        "{r:?}"
    );
    assert!(d.log.iter().any(|n| n == "preflight"));
    untouched(&d, &before);

    // Cancel.
    let w = World::new(Scenario::ReplacesOlder);
    run_ok(&w).await;
    let mut probe = w.disk(RUNNING);
    cancel(&mut probe).unwrap();
    let at = |name: &str| probe.log.iter().position(|n| n == name).unwrap() + 1;
    assert!(at("preflight") < at("remove_boot_image"));
    let w = World::new(Scenario::ReplacesOlder);
    run_ok(&w).await;
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.faults.fail_at = Some(at("preflight"));
    assert!(matches!(cancel(&mut d), Err(StageError::Disk(_))));
    untouched(&d, &before);
}

/// The record's temporary file, left by a cut, is removed at the start of the next run.
#[tokio::test]
async fn a_temporary_file_left_by_a_cut_is_removed_by_the_next_run() {
    let w = World::new(Scenario::Empty);
    let mut probe = w.disk(RUNNING);
    run(&mut probe, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let first_record = probe.log.iter().position(|n| n == "write_record").unwrap() + 1;
    let w = World::new(Scenario::Empty);
    let mut d = w.disk(RUNNING);
    d.faults.cut_at = Some(first_record);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap_err();
    // A truncated temporary file, and no record: the cut never leaves a half-written record.
    assert!(d.has_record_temp());
    assert_eq!(d.peek_record(), None);
    let mut d = w.disk(RUNNING);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    assert!(!d.has_record_temp());
    assert!(
        !d.peek_boot_images()
            .iter()
            .any(|n| n.starts_with(TEMP_PREFIX))
    );
}
#[test]
fn the_bundle_directory_is_read_strictly() {
    let w = World::new(Scenario::Empty);
    let files = bundle::load(&w.bundle).unwrap();
    assert_eq!(files.uki, UKI);
    assert_eq!(files.sig, sig_bytes());
    assert_eq!([files.usr_len, files.verity_len], [SIZES[0], SIZES[1]]);
    // Other files are ignored; a second boot image, a missing partition and a file named like a
    // build file but not as one are not.
    std::fs::write(w.bundle.join("README"), b"x").unwrap();
    assert!(bundle::load(&w.bundle).is_ok());
    std::fs::write(w.bundle.join("torngat_2026.3.0.efi"), b"x").unwrap();
    assert!(matches!(
        bundle::load(&w.bundle),
        Err(StageError::Bundle(_))
    ));
    std::fs::remove_file(w.bundle.join("torngat_2026.3.0.efi")).unwrap();
    std::fs::write(w.bundle.join("something.raw"), b"x").unwrap();
    assert!(matches!(
        bundle::load(&w.bundle),
        Err(StageError::Bundle(_))
    ));
    std::fs::remove_file(w.bundle.join("something.raw")).unwrap();
    let first = std::fs::read_dir(&w.bundle)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "raw"))
        .unwrap();
    std::fs::remove_file(first).unwrap();
    assert!(matches!(
        bundle::load(&w.bundle),
        Err(StageError::Bundle(_))
    ));
    // A name with an escape character is not shown as it is.
    let w = World::new(Scenario::Empty);
    std::fs::write(w.bundle.join("evil\u{1b}[31mred.raw"), b"x").unwrap();
    let Err(StageError::Bundle(said)) = bundle::load(&w.bundle) else {
        panic!("a file named like no file of the build was accepted");
    };
    assert!(said.contains("evil"), "{said:?}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    // A directory named like a file of the build is not a regular file.
    let w = World::new(Scenario::Empty);
    let uki = w.bundle.join(format!("torngat_{NEW}.efi"));
    std::fs::remove_file(&uki).unwrap();
    std::fs::create_dir(&uki).unwrap();
    assert!(matches!(
        bundle::load(&w.bundle),
        Err(StageError::Bundle(m)) if m.contains("not a regular file") || m.contains("directory")
    ));
    // A link is not a file of the bundle.
    let w = World::new(Scenario::Empty);
    let target = w.bundle.join("elsewhere");
    let uki = w.bundle.join(format!("torngat_{NEW}.efi"));
    std::fs::rename(&uki, &target).unwrap();
    std::os::unix::fs::symlink(&target, &uki).unwrap();
    assert!(matches!(
        bundle::load(&w.bundle),
        Err(StageError::Bundle(_))
    ));
}

/// Where the block whose opening brace is just before `body` closes (the index of its `}`).
fn closing_brace(body: &str) -> Option<usize> {
    let mut depth = 1usize;
    body.char_indices().find_map(|(j, c)| {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(j)
    })
}

/// `source` without its `#[cfg(test)]` items: each ends at the `;` that closes it (`mod tests;`)
/// or at the `}` that closes its first `{` (brace-balanced), whichever comes first.
fn without_test_items(source: &str) -> String {
    const MARK: &str = "#[cfg(test)]";
    let mut out = String::new();
    let mut rest = source;
    while let Some(i) = rest.find(MARK) {
        out.push_str(&rest[..i]);
        let after = &rest[i + MARK.len()..];
        let end = match (after.find(';'), after.find('{')) {
            (Some(semi), Some(brace)) if semi < brace => semi + 1,
            (Some(semi), None) => semi + 1,
            (_, Some(brace)) => {
                let body = &after[brace + 1..];
                brace + 1 + closing_brace(body).unwrap() + 1
            }
            (None, None) => panic!("a #[cfg(test)] with no item"),
        };
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

#[test]
fn the_scan_cuts_only_test_items() {
    let text =
        "a\n#[cfg(test)]\nmod testdisk;\nb\n#[cfg(test)]\nmod tests {\n fn t() { x }\n}\nc\n";
    assert_eq!(without_test_items(text), "a\n\nb\n\nc\n");
}

#[test]
fn nothing_here_touches_the_tpm() {
    // The code of the stage module (comments and test items left out, nothing else) names no TPM,
    // key, re-sealing or encrypted-disk tool: the disk stays bound to what it was.
    let sources = [
        ("mod.rs", include_str!("mod.rs")),
        ("bundle.rs", include_str!("bundle.rs")),
        ("record.rs", include_str!("record.rs")),
        ("state.rs", include_str!("state.rs")),
        ("system.rs", include_str!("system.rs")),
    ];
    let forbidden = [
        "cryptenroll",
        "cryptsetup",
        "tss_esapi",
        "tpm2",
        "tpm_helper",
        "crate::tpm",
        "NodeKey",
        "seal",
    ];
    for (file, source) in sources {
        let code = without_test_items(source);
        // The scan reaches the code that matters, and cut the tests.
        assert!(
            !code.contains("#[test]") && !code.contains("mod tests"),
            "{file}"
        );
        assert!(
            code.len() > source.len() / 3,
            "{file}: nearly all of it was cut"
        );
        if file == "mod.rs" {
            assert!(code.contains("async fn stage_steps"), "{file}");
            assert!(code.contains("pub fn cancel"), "{file}");
        }
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for word in forbidden {
                assert!(!line.contains(word), "{file}: {word} in: {line}");
            }
        }
    }
}

/// A node after the power came back: the same files, another boot id.
fn after_power_cut(w: &World) -> FileDisk {
    let mut d = w.disk(RUNNING);
    d.booted.boot_id = LATER_BOOT.into();
    d
}

/// The call numbers of a whole stage on `scenario`: those of the last `set_label` and of
/// `install_boot_image`.
async fn call_numbers(scenario: Scenario) -> (usize, usize) {
    let w = World::new(scenario);
    let mut probe = w.disk(RUNNING);
    run(&mut probe, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let last_label = probe.log.iter().rposition(|n| n == "set_label").unwrap() + 1;
    let install = probe
        .log
        .iter()
        .position(|n| n == "install_boot_image")
        .unwrap()
        + 1;
    (last_label, install)
}

/// The machine restarted after a stage that was cut, or failed, at any call up to and including
/// the final label: the slot does not hold the version complete, so it was never booted, and
/// `cancel` cleans it whatever the boot id says. The status says the write was interrupted before
/// and nothing of the version is left after.
#[tokio::test]
async fn cancel_after_a_power_cut_cleans_every_incomplete_slot() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let (last_label, _) = call_numbers(scenario).await;
        let mut cancelled = 0;
        for k in 1..=last_label {
            for cut in [false, true] {
                let what = format!(
                    "{scenario:?}, {} at call {k}",
                    if cut { "cut" } else { "failure" }
                );
                let w = World::new(scenario);
                let before = snapshot(&w.disk(RUNNING));
                let mut d = w.disk(RUNNING);
                if cut {
                    d.faults.cut_at = Some(k);
                } else {
                    d.faults.fail_at = Some(k);
                }
                run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
                    .await
                    .unwrap_err();
                if d.peek_record().is_none() {
                    continue;
                }
                let mut later = after_power_cut(&w);
                assert_eq!(status_of(&later, RUNNING), failed_interrupted(), "{what}");
                assert_eq!(cancel(&mut later).unwrap(), v(NEW), "{what}");
                let after = snapshot(&later);
                assert_eq!(after.record, None, "{what}");
                assert!(!after.esp.keys().any(|n| n.contains(NEW)), "{what}");
                invariants(&before, &later, &what);
                let emptied = (4..7).all(|i| after.table[i].label == layout::EMPTY);
                let previous = (0..3).all(|k| after.table[4 + k].label == labels(OLD)[k]);
                assert!(emptied || previous, "{what}: {:?}", after.table);
                // The same state as after a cancel in the same boot: nothing is left to stage over.
                run_again(&w).await;
                cancelled += 1;
            }
        }
        assert!(cancelled >= last_label, "{scenario:?}: {cancelled}");
    }
}

/// The machine restarted after a whole stage: the slot holds the record's version complete with
/// its boot image, and the record is marked installed. That version may have been tried, and
/// `cancel` refuses and changes nothing.
#[tokio::test]
async fn cancel_after_a_restart_refuses_a_whole_stage() {
    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    let mut later = after_power_cut(&w);
    let before = snapshot(&later);
    assert!(matches!(
        cancel(&mut later),
        Err(StageError::CannotCancel(_))
    ));
    untouched(&later, &before);
}

/// A cut during the write of the temporary boot image, before its rename: the slot is complete
/// and labelled, the record is not marked installed, the boot partition holds a temporary file
/// (truncated, or whole when `whole`) and no boot image of the version. It was never started, so
/// `cancel` cleans after a restart as well.
async fn cut_during_the_temp_write(scenario: Scenario, whole: bool) -> (World, Snapshot, FileDisk) {
    let (_, install) = call_numbers(scenario).await;
    let w = World::new(scenario);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.faults.cut_at = Some(install);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap_err();
    let temp = format!("{TEMP_PREFIX}torngat_{NEW}+1.efi.tmp");
    if whole {
        d.put_boot_image(&temp, UKI);
    }
    let files = d.peek_boot_images();
    assert!(files.contains(&temp), "{files:?}");
    assert!(
        !files
            .iter()
            .any(|n| n.starts_with("torngat_") && n.contains(NEW))
    );
    assert!(!Record::parse(&d.peek_record().unwrap()).unwrap().installed);
    (w, before, d)
}

/// After a restart `cancel` cleans a slot complete for the record's version when no boot image of
/// it exists (only a temporary file, truncated or whole, with or without an empty file under the
/// final name): the version cannot have been started.
#[tokio::test]
async fn cancel_after_a_restart_cleans_a_cut_during_the_temp_write() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        for whole in [false, true] {
            for empty_final in [false, true] {
                let what = format!("{scenario:?}, whole {whole}, empty final {empty_final}");
                let (w, before, d) = cut_during_the_temp_write(scenario, whole).await;
                if empty_final {
                    d.empty_boot_image(&format!("torngat_{NEW}+1.efi"));
                }
                let mut later = after_power_cut(&w);
                assert_eq!(cancel(&mut later).unwrap(), v(NEW), "{what}");
                assert_cancelled(&later, &before, &what);
                run_again(&w).await;
            }
        }
    }
}

/// After a restart `cancel` still refuses when the version may have been started: a record not
/// marked installed but a non-empty boot image of the version (any counter, or none) is there
/// (the boot loader may have chosen it), and a record marked installed whose boot image was
/// removed by hand (a record marked installed is never bypassed). Nothing is changed.
#[tokio::test]
async fn cancel_after_a_restart_refuses_what_may_have_been_started() {
    for name in [
        format!("torngat_{NEW}+1.efi"),
        format!("torngat_{NEW}+0-1.efi"),
        format!("torngat_{NEW}.efi"),
    ] {
        let (w, _, d) = cut_during_the_temp_write(Scenario::ReplacesOlder, false).await;
        d.put_boot_image(&name, b"a boot image the loader may have used");
        let mut later = after_power_cut(&w);
        let before = snapshot(&later);
        let r = cancel(&mut later);
        assert!(
            matches!(r, Err(StageError::CannotCancel(_))),
            "{name}: {r:?}"
        );
        untouched(&later, &before);
    }

    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    assert!(Record::parse(&d.peek_record().unwrap()).unwrap().installed);
    d.remove_boot_image(&format!("torngat_{NEW}+1.efi"))
        .unwrap();
    let mut later = after_power_cut(&w);
    let before = snapshot(&later);
    let r = cancel(&mut later);
    assert!(matches!(r, Err(StageError::CannotCancel(_))), "{r:?}");
    untouched(&later, &before);
}

/// `cancel` also empties a complete image of another version that has no boot image: it cannot
/// be started, and status would show it as an update that failed. With its boot image it stays.
#[tokio::test]
async fn cancel_empties_a_complete_image_without_a_boot_image_only() {
    for boot_id in [BOOT, LATER_BOOT] {
        for has_boot_image in [true, false] {
            let what = format!("{boot_id}, boot image {has_boot_image}");
            let w = World::new(Scenario::ReplacesOlder);
            let old_uki = format!("torngat_{OLD}.efi");
            if !has_boot_image {
                w.disk(RUNNING).remove_boot_image(&old_uki).unwrap();
            }
            w.disk(RUNNING)
                .put_record(&record_of(NEW, false).to_bytes());
            let before = snapshot(&w.disk(RUNNING));
            let mut d = w.disk(RUNNING);
            d.booted.boot_id = boot_id.into();
            assert_eq!(cancel(&mut d).unwrap(), v(NEW), "{what}");
            let after = snapshot(&d);
            assert_eq!(after.record, None, "{what}");
            assert_eq!(after.parts, before.parts, "{what}: no partition is written");
            assert_eq!(after.table[..4], before.table[..4], "{what}");
            let slot_labels: Vec<_> = (4..7).map(|i| after.table[i].label.clone()).collect();
            if has_boot_image {
                assert_eq!(slot_labels, labels(OLD), "{what}");
                assert_eq!(after.esp, snapshot_without_record(&before).esp, "{what}");
                assert!(after.esp.contains_key(&old_uki), "{what}");
            } else {
                assert_eq!(slot_labels, ["_empty"; 3], "{what}");
                assert!(!after.esp.keys().any(|n| n.contains(OLD)), "{what}");
                assert_eq!(after.esp, before.esp, "{what}");
                assert_eq!(status_of(&d, RUNNING), HostUpdate::None, "{what}");
            }
        }
    }
}

fn snapshot_without_record(s: &Snapshot) -> Snapshot {
    Snapshot {
        record: None,
        ..s.clone()
    }
}

/// While the running boot is from a counted boot entry that was not marked good (a trial not yet
/// confirmed, or an entry with no tries left chosen by hand), the other slot holds the fallback:
/// `stage` refuses and writes nothing. A counted entry marked good, or no counter at all, it goes
/// on; when the state cannot be read, it refuses. The seam's answer from `Boot` is
/// `counted && !blessed`.
#[tokio::test]
async fn stage_is_refused_while_the_running_version_was_never_confirmed() {
    let w = World::new(Scenario::ReplacesOlder);
    let before = snapshot(&w.disk(RUNNING));
    // (what the seam says, refused with NotMarkedGood, refused with a disk error)
    for (state, refused) in [
        (Some(true), Some(true)),
        (None, Some(false)),
        (Some(false), None),
    ] {
        let mut d = w.disk(RUNNING);
        d.not_marked_good = state;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        match refused {
            Some(not_good) => {
                assert!(
                    matches!(&r, Err(StageError::NotMarkedGood)) == not_good
                        && matches!(&r, Err(StageError::Disk(_))) != not_good,
                    "{state:?}: {r:?}"
                );
                untouched(&d, &before);
            }
            None => assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}"),
        }
    }
    // What the real disk derives from the boot loader's and the image's answers.
    let boot = |trial, counted, blessed| Boot {
        trial,
        counted,
        blessed,
    };
    for (b, refused) in [
        (boot(false, true, false), true),   // no tries left, chosen by hand
        (boot(true, true, false), true),    // a trial not yet confirmed
        (boot(true, true, true), false),    // a trial that was marked good
        (boot(false, false, false), false), // an entry marked good, booted again
    ] {
        assert_eq!(super::system::not_marked_good(b), refused, "{b:?}");
    }
    assert!(
        StageError::NotMarkedGood
            .to_string()
            .contains("restart into a confirmed version, or wait until this one is confirmed")
    );
}

/// `stage` refuses when the boot partition holds a boot image of a version that is not the
/// running one, the one in the other slot or the one staged: it is named, not deleted, and
/// nothing is written. Those three, and files that are not boot images, go on.
#[tokio::test]
async fn stage_is_refused_for_a_boot_image_of_another_version() {
    let w = World::new(Scenario::ReplacesOlder);
    for name in [
        "torngat_2026.1.5.efi",
        "torngat_2026.1.5+1.efi",
        "torngat_2026.1.5+0-2.efi",
    ] {
        let mut d = w.disk(RUNNING);
        d.put_boot_image(name, b"left by hand");
        let before = snapshot(&d);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(
            matches!(&r, Err(StageError::UnexpectedBootImage(n)) if n == name),
            "{name}: {r:?}"
        );
        assert!(r.unwrap_err().to_string().contains(name));
        untouched(&d, &before);
        assert!(d.peek_boot_images().iter().any(|n| n == name));
    }
    // The allowed versions (the running one and the slot's are there already), the new one left
    // by an earlier try, and names that are not boot images (a fresh node: `w` keeps the files
    // above).
    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    d.put_boot_image(&format!("torngat_{NEW}+0-1.efi"), b"an earlier try");
    d.put_boot_image("torngat_2026.1.5.efi.part", b"not a boot image");
    d.put_boot_image("notes.txt", b"not a boot image");
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
}

/// `cancel` does not need the trial state, but it checks the booted slot as `stage` does through
/// `check`: its labels must name the running version.
#[tokio::test]
async fn cancel_checks_the_booted_slot() {
    type Change = fn(&FileDisk);
    let kinds: [(&str, Change); 2] = [
        ("booted slot of another version", |d| {
            for (i, l) in labels("2026.1.1").iter().enumerate() {
                d.set_entry(i + 1, Some(l), None);
            }
        }),
        ("booted slot empty", |d| {
            for i in 1..=3 {
                d.set_entry(i, Some("_empty"), None);
            }
        }),
    ];
    for (what, change) in kinds {
        let w = World::new(Scenario::ReplacesOlder);
        run_ok(&w).await;
        change(&w.disk(RUNNING));
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        assert!(
            matches!(cancel(&mut d), Err(StageError::CannotCancel(_))),
            "{what}"
        );
        untouched(&d, &before);
    }
}

/// The preflight resolves only the three partitions of the slot to write: the partitions of the
/// booted slot, which the running `/usr` is built on, are refused by the guard of the write
/// paths (as the real disk refuses them), so a preflight that asked for one that way would fail
/// on every real node.
#[tokio::test]
async fn the_preflight_resolves_only_the_slot_to_write() {
    for booted_slot in [Slot::A, Slot::B] {
        let w = World::with(RUNNING, booted_slot, &labels(OLD));
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        let target = other(booted_slot);
        d.preflight(target).unwrap();
        // The guard is the real one's: the booted slot's partitions are refused on every write
        // path, and so is a preflight for the booted slot.
        d.preflight(booted_slot).unwrap_err();
        // (The signature partition is not one the `usr` device is built on.)
        for part in &slot_parts(booted_slot)[..2] {
            let part = *part;
            assert!(d.set_label(part, "_empty").is_err(), "{part}");
            assert!(
                d.set_uuid(part, Uuid::from_bytes([3; 16])).is_err(),
                "{part}"
            );
        }
        assert_eq!(snapshot(&d), before);
        // The whole commands work with the guard in place, in either slot.
        let mut d = w.disk(RUNNING);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(
            matches!(r, Ok(Outcome::Staged(_))),
            "{booted_slot:?}: {r:?}"
        );
        assert_eq!(cancel(&mut w.disk(RUNNING)).unwrap(), v(NEW));
    }
}

/// A target partition that is mounted or held open elsewhere is refused by the preflight, before
/// the record, the removal of the old boot image and the labels: the disk is as it was, byte for
/// byte, and the message names the partition and says nothing was changed.
#[tokio::test]
async fn a_busy_target_partition_is_refused_before_anything_changes() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        for busy in [4, 5, 6] {
            let w = World::new(scenario);
            let before = snapshot(&w.disk(RUNNING));
            let mut d = w.disk(RUNNING);
            d.busy = vec![busy];
            let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
            let Err(StageError::Disk(e)) = r else {
                panic!("{scenario:?}, partition {busy}: {r:?}");
            };
            assert!(
                e.0.contains(&format!("partition {busy}")) && e.0.contains("nothing was changed"),
                "{e}"
            );
            untouched(&d, &before);
            assert!(d.log.iter().any(|n| n == "preflight"));
        }
    }
}

/// The boot partition must have room for the new boot image and a margin, counting the old boot
/// image that is removed first: short of it, nothing is changed and the message says how much is
/// needed.
#[tokio::test]
async fn a_boot_partition_short_of_space_is_refused_before_anything_changes() {
    let need = UKI.len() as u64 + BOOT_SPACE_MARGIN;
    let old = b"an older boot image".len() as u64;
    for (scenario, reclaimed) in [(Scenario::Empty, 0), (Scenario::ReplacesOlder, old)] {
        let w = World::new(scenario);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        d.boot_free = need - reclaimed - 1;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        let Err(e @ StageError::BootSpace { need_mib, .. }) = r else {
            panic!("{scenario:?}: {r:?}");
        };
        assert_eq!(need_mib, need.div_ceil(1 << 20));
        let text = e.to_string();
        assert!(
            text.contains("short of space")
                && text.contains(&format!("{need_mib} MiB"))
                && text.contains("nothing was changed"),
            "{text}"
        );
        untouched(&d, &before);
        // One byte more and it goes on.
        let mut d = w.disk(RUNNING);
        d.boot_free = need - reclaimed;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(_))), "{scenario:?}: {r:?}");
    }
}

/// A temporary file left by an interrupted run is removed after the space check, so its size
/// counts as free: short by exactly that size, `stage` goes on; one byte shorter, it is refused
/// with nothing changed.
#[tokio::test]
async fn a_leftover_temporary_file_counts_as_free_space() {
    let need = UKI.len() as u64 + BOOT_SPACE_MARGIN;
    let temp_name = format!("{TEMP_PREFIX}torngat_{NEW}+1.efi.tmp");
    let temp = [7u8; 1000];
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let reclaimed = temp.len() as u64
            + if matches!(scenario, Scenario::ReplacesOlder) {
                b"an older boot image".len() as u64
            } else {
                0
            };
        let w = World::new(scenario);
        w.disk(RUNNING).put_boot_image(&temp_name, &temp);
        let before = snapshot(&w.disk(RUNNING));
        let mut d = w.disk(RUNNING);
        d.boot_free = need - reclaimed - 1;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Err(StageError::BootSpace { .. })), "{r:?}");
        untouched(&d, &before);
        let mut d = w.disk(RUNNING);
        d.boot_free = need - reclaimed;
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(_))), "{scenario:?}: {r:?}");
        assert!(!d.peek_boot_images().contains(&temp_name));
    }
}

/// A power cut at the boot image's rename, as a vfat boot partition can leave it: the final name
/// is there, empty, the temporary file is gone, the record does not say the boot image is
/// installed. (The assertion of `invariants` that a boot image of a version has the verified bytes
/// cannot hold here, so this state has assertions of its own.)
async fn cut_at_the_rename(scenario: Scenario) -> (World, Snapshot, FileDisk) {
    let (_, install) = call_numbers(scenario).await;
    let w = World::new(scenario);
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.faults.cut_at = Some(install);
    d.faults.cut_empty = true;
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap_err();
    let name = format!("torngat_{NEW}+1.efi");
    assert_eq!(d.peek_boot_image(&name), b"");
    assert!(
        !d.peek_boot_images()
            .iter()
            .any(|n| n.starts_with(TEMP_PREFIX))
    );
    assert!(!Record::parse(&d.peek_record().unwrap()).unwrap().installed);
    (w, before, d)
}

#[tokio::test]
async fn an_empty_boot_image_after_a_cut_is_an_interrupted_write() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let (w, before, d) = cut_at_the_rename(scenario).await;
        // The slot is complete and labelled; the running slot and its boot image are untouched.
        let after = snapshot(&d);
        assert_eq!(after.table[..4], before.table[..4]);
        assert_eq!(after.table[7], before.table[7]);
        assert_eq!(after.parts[..3], before.parts[..3]);
        assert_eq!(after.parts[3..], [usr_bytes(), verity_bytes(), sig_bytes()]);
        let running_uki = format!("torngat_{RUNNING}.efi");
        assert_eq!(after.esp[&running_uki], RUNNING_UKI);
        // Status, in the same boot and after the machine started again.
        assert_eq!(status_of(&d, RUNNING), failed_interrupted());
        assert_eq!(
            status_of(&after_power_cut(&w), RUNNING),
            failed_interrupted()
        );
    }
}

#[tokio::test]
async fn cancel_removes_an_empty_boot_image_left_by_a_cut() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        for boot_id in [BOOT, LATER_BOOT] {
            let (w, before, _) = cut_at_the_rename(scenario).await;
            let mut d = w.disk(RUNNING);
            d.booted.boot_id = boot_id.into();
            assert_eq!(cancel(&mut d).unwrap(), v(NEW), "{scenario:?} {boot_id}");
            assert_cancelled(&d, &before, "cancel after a cut at the rename");
            run_again(&w).await;
        }
    }
}

#[tokio::test]
async fn a_new_stage_replaces_an_empty_boot_image_left_by_a_cut() {
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let (w, before, _) = cut_at_the_rename(scenario).await;
        let mut d = after_power_cut(&w);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(_))), "{scenario:?}: {r:?}");
        let after = snapshot(&d);
        assert_eq!(after.esp[&format!("torngat_{NEW}+1.efi")], UKI);
        assert!(!after.esp.keys().any(|n| n.starts_with(TEMP_PREFIX)));
        let running_uki = format!("torngat_{RUNNING}.efi");
        assert_eq!(after.esp[&running_uki], RUNNING_UKI);
        assert_eq!(after.parts[..3], before.parts[..3]);
        invariants(&before, &d, "a stage after a cut at the rename");
    }
}

/// An empty file never counts as a boot image of a version: not for the refusal of a boot image
/// of another version, not for the slot rule of `cancel`; and a complete boot image of the
/// record's version that has not been marked installed, with the machine started since, may have
/// been tried, so `cancel` still refuses it.
#[tokio::test]
async fn an_empty_file_is_no_boot_image_of_a_version() {
    // Stage: an empty `torngat_2026.1.5+1.efi` does not stop it, and is left where it is.
    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    d.empty_boot_image("torngat_2026.1.5+1.efi");
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
    assert!(
        d.peek_boot_images()
            .contains(&"torngat_2026.1.5+1.efi".to_owned())
    );

    // Cancel: the other slot holds another version complete and only an empty file stands for
    // its boot image: the slot is emptied, as for a slot with no boot image, the file removed.
    let w = World::new(Scenario::ReplacesOlder);
    let old_uki = format!("torngat_{OLD}.efi");
    w.disk(RUNNING).empty_boot_image(&old_uki);
    w.disk(RUNNING)
        .put_record(&record_of(NEW, false).to_bytes());
    let mut d = w.disk(RUNNING);
    assert_eq!(cancel(&mut d).unwrap(), v(NEW));
    assert!((4..7).all(|i| d.peek_table()[i].label == layout::EMPTY));
    assert!(!d.peek_boot_images().contains(&old_uki));

    // Cancel after a restart: a complete boot image, the record not marked installed.
    let w = World::new(Scenario::ReplacesOlder);
    let mut probe = w.disk(RUNNING);
    run(&mut probe, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap();
    // The last call is the record marked installed.
    let w = World::new(Scenario::ReplacesOlder);
    let mut d = w.disk(RUNNING);
    d.faults.cut_at = Some(probe.calls());
    run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
        .await
        .unwrap_err();
    assert_eq!(d.peek_boot_image(&format!("torngat_{NEW}+1.efi")), UKI);
    let mut later = after_power_cut(&w);
    let before = snapshot(&later);
    assert!(matches!(
        cancel(&mut later),
        Err(StageError::CannotCancel(_))
    ));
    untouched(&later, &before);
}

/// The name the image tool's default gives the first boot image of an image (kernel version and
/// the usr hash): not a name this command reads.
const INSTALL_NAME: &str = "torngat-6.12.57+deb13-amd64-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.efi";

/// A cancel that has something to do: a record of `NEW` that was not marked installed.
fn put_cancellable_record(w: &World) {
    w.disk(RUNNING)
        .put_record(&record_of(NEW, false).to_bytes());
}

/// A file ending in `.efi` that does not parse as `torngat_<version>[+tries[-done]].efi` is
/// refused by `stage` and by `cancel`, empty or not, whatever the case of the suffix, with
/// nothing changed (a boot image under the name the image build gave before it used the update's
/// name would otherwise be invisible to both: its slot overwritten, its entry left pointing at a
/// slot that no longer holds it).
#[tokio::test]
async fn a_boot_image_with_another_name_is_refused_before_anything_changes() {
    let names = [
        INSTALL_NAME,
        "torngat_2026.1.5.EFI",
        "torngat_2026.1.5+1.Efi",
        "TORNGAT_2026.1.5.efi",
        "other.efi",
    ];
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        for name in names {
            for content in [&b"a boot image"[..], b""] {
                let what = format!("{scenario:?} {name} ({} bytes)", content.len());
                // stage
                let w = World::new(scenario);
                let mut d = w.disk(RUNNING);
                d.put_boot_image(name, content);
                let before = snapshot(&d);
                let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
                let Err(e @ StageError::BootImageName(_)) = r else {
                    panic!("stage {what}: {r:?}");
                };
                let text = e.to_string();
                assert!(
                    text.contains(name)
                        && text.contains("torngat_<version>.efi")
                        && text.contains("Rename it")
                        && text.contains("remove it")
                        && text.contains("nothing was changed"),
                    "{what}: {text}"
                );
                untouched(&d, &before);
                // cancel
                let w = World::new(scenario);
                put_cancellable_record(&w);
                let mut d = w.disk(RUNNING);
                d.put_boot_image(name, content);
                let before = snapshot(&d);
                let r = cancel(&mut d);
                assert!(
                    matches!(&r, Err(StageError::BootImageName(n)) if n == name),
                    "cancel {what}: {r:?}"
                );
                untouched(&d, &before);
            }
        }
    }
}

/// What the rule above does not refuse: a file that does not end in `.efi`, whatever it is
/// called, and this command's own temporary files, even one that ends in `.efi`; `stage` goes on
/// and removes the temporary files, `cancel` too.
#[tokio::test]
async fn only_files_ending_in_efi_that_are_not_temporary_are_refused_by_name() {
    let temp = format!("{TEMP_PREFIX}torngat_{NEW}+1.efi.tmp");
    let odd_temp = format!("{TEMP_PREFIX}anything.efi");
    let others = [
        INSTALL_NAME.strip_suffix(".efi").unwrap(),
        "torngat-6.12.57.efi.bak",
        "notes.txt",
        "efi",
        &temp,
        &odd_temp,
    ];
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let w = World::new(scenario);
        let mut d = w.disk(RUNNING);
        for name in others {
            d.put_boot_image(name, b"not a boot image");
        }
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(_))), "{scenario:?}: {r:?}");
        let left = d.peek_boot_images();
        assert!(
            !left.contains(&temp) && !left.contains(&odd_temp),
            "{left:?}"
        );
        assert!(left.contains(&"notes.txt".to_owned()), "{left:?}");

        let w = World::new(scenario);
        put_cancellable_record(&w);
        let mut d = w.disk(RUNNING);
        for name in others {
            d.put_boot_image(name, b"not a boot image");
        }
        assert_eq!(cancel(&mut d).unwrap(), v(NEW), "{scenario:?}");
        let left = d.peek_boot_images();
        assert!(
            !left.contains(&temp) && !left.contains(&odd_temp),
            "{left:?}"
        );
        assert!(left.contains(&"notes.txt".to_owned()), "{left:?}");
    }
}

/// A power cut at the boot image's rename that left both names with the whole boot image (the
/// two may share one cluster chain): `stage` and `cancel` refuse, with nothing changed, and
/// neither removes either file.
#[tokio::test]
async fn two_names_for_one_boot_image_are_refused_before_anything_changes() {
    let name = format!("torngat_{NEW}+1.efi");
    let temp = temp_name(&name);
    for scenario in [Scenario::Empty, Scenario::ReplacesOlder] {
        let (_, install) = call_numbers(scenario).await;
        let w = World::new(scenario);
        let mut d = w.disk(RUNNING);
        d.faults.cut_at = Some(install);
        d.faults.cut_shared = true;
        run(&mut d, &w.bundle, &mut Targets::exactly(NEW))
            .await
            .unwrap_err();
        assert_eq!(d.peek_boot_image(&name), d.peek_boot_image(&temp));
        // After the restart, and in the same boot (cancel would otherwise refuse for another
        // reason).
        for boot_id in [LATER_BOOT, BOOT] {
            let mut d = w.disk(RUNNING);
            d.booted.boot_id = boot_id.into();
            let before = snapshot(&d);
            let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
            let Err(e @ StageError::SharedBootImage(_)) = r else {
                panic!("stage {scenario:?} {boot_id}: {r:?}");
            };
            let text = e.to_string();
            assert!(
                text.contains(&name)
                    && text.contains("fsck.vfat")
                    && text.contains("rescue system")
                    && text.contains("nothing was changed"),
                "{text}"
            );
            untouched(&d, &before);
            let r = cancel(&mut d);
            assert!(
                matches!(&r, Err(StageError::SharedBootImage(n)) if *n == name),
                "cancel {scenario:?} {boot_id}: {r:?}"
            );
            untouched(&d, &before);
        }
    }
}

/// After a trial the boot loader renames the boot image (`+1` to `+0-1`, then to no counter when
/// marked good) while a temporary file may still share its data: the guard looks at every boot
/// image of the temporary file's version, whatever its counter. `stage` and `cancel` refuse, with
/// nothing changed; also beside the running version's own boot image. A file of another version
/// with the same size is not refused: a temporary file is only ever renamed to a boot image of its
/// own version, so nothing ties the two.
#[tokio::test]
async fn a_temporary_boot_image_is_refused_beside_a_renamed_boot_image_of_its_version() {
    let data = &b"a boot image that the boot loader has renamed since"[..];
    // (version of the temporary file, name beside it, refused)
    let cases = [
        (NEW, format!("torngat_{NEW}+0-1.efi"), true),
        (NEW, format!("torngat_{NEW}.efi"), true),
        (NEW, format!("TORNGAT_{NEW}+0-1.EFI"), true),
        (RUNNING, format!("torngat_{RUNNING}.efi"), true),
        (NEW, format!("torngat_{RUNNING}.efi"), false),
    ];
    for (version, beside, refused) in cases {
        let temp = temp_name(&format!("torngat_{version}+1.efi"));
        let w = World::new(Scenario::Empty);
        put_cancellable_record(&w);
        let mut d = w.disk(RUNNING);
        d.put_boot_image(&temp, data);
        d.put_boot_image(&beside, data);
        let before = snapshot(&d);
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        let c = cancel(&mut d);
        if refused {
            assert!(
                matches!(&r, Err(StageError::SharedBootImage(n)) if n.eq_ignore_ascii_case(&beside)),
                "stage {beside}: {r:?}"
            );
            assert!(
                matches!(&c, Err(StageError::SharedBootImage(n)) if n.eq_ignore_ascii_case(&beside)),
                "cancel {beside}: {c:?}"
            );
            untouched(&d, &before);
        } else {
            assert!(matches!(r, Ok(Outcome::Staged(_))), "stage {beside}: {r:?}");
        }
    }
}

/// What the guard against two names does not refuse: a temporary file with no file of the final
/// name (what a cut during its write leaves, truncated or whole), an empty final file (a cut at
/// the rename), and a final file of another size. `stage` goes on and removes the temporary file.
#[tokio::test]
async fn a_temporary_boot_image_is_refused_only_beside_a_non_empty_file_of_its_size() {
    let name = format!("torngat_{NEW}+1.efi");
    let temp = temp_name(&name);
    let whole = &b"a boot image of some size"[..];
    type Case<'a> = (&'a str, Option<&'a [u8]>, &'a [u8]);
    let cases: [Case; 4] = [
        ("whole temp, no final", None, whole),
        ("truncated temp, no final", None, &whole[..5]),
        ("empty final", Some(b""), whole),
        ("final of another size", Some(&whole[..5]), whole),
    ];
    for (what, final_file, temp_bytes) in cases {
        let w = World::new(Scenario::ReplacesOlder);
        let mut d = w.disk(RUNNING);
        d.put_boot_image(&temp, temp_bytes);
        if let Some(bytes) = final_file {
            d.put_boot_image(&name, bytes);
        }
        let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
        assert!(matches!(r, Ok(Outcome::Staged(_))), "{what}: {r:?}");
        assert!(!d.peek_boot_images().contains(&temp), "{what}");
    }
}

/// A node that was installed with its boot image under the update's name (`torngat_V0.efi`, no
/// counter) in slot A, got V1 in slot B (kept, now running) and is staged V2: the slot to
/// overwrite is A, V0's boot image is removed before A is relabelled, and nothing naming V0 is
/// left.
#[tokio::test]
async fn the_boot_image_of_the_installed_version_is_removed_before_its_slot_is_relabelled() {
    const V0: &str = "2026.1.0";
    const V1: &str = "2026.1.1";
    // The running one is in slot B; slot A (data, hash, signature) holds V0 with its boot image.
    let w = World::with(V1, Slot::B, &labels(V0));
    let mut d = w.disk(V1);
    assert!(d.peek_boot_images().contains(&format!("torngat_{V0}.efi")));
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
    let removed = d.log.iter().position(|n| n == "remove_boot_image").unwrap();
    let relabelled = d.log.iter().position(|n| n == "set_label").unwrap();
    assert!(removed < relabelled, "{:?}", d.log);
    assert_eq!(
        d.peek_boot_images(),
        [format!("torngat_{V1}.efi"), format!("torngat_{NEW}+1.efi")]
    );
    assert!(d.peek_table()[1..4].iter().all(|p| !p.label.contains(V0)));
}
