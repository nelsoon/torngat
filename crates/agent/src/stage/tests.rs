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

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

fn booted(running: &str) -> Booted {
    Booted {
        running_version: running.into(),
        usrhash: RootHash::from_hex(&format!("{}{}", "ab".repeat(16), "cd".repeat(16))).unwrap(),
        pcr_public_key: PCR.to_vec(),
        certificate: IMAGE_CRT.to_vec(),
        // A day before the stage command starts.
        boot_time: when() - time::Duration::days(1),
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
        .and_then(|r| pending(&r, running, &slots, Some(d.booted.boot_time)));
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
        let Some((version, counter)) = parse_uki_name(name) else {
            assert!(name.starts_with(TEMP_PREFIX), "{what}: stray {name}");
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
        // Once the node has started since, the version was tried and is not the one that runs.
        let mut later = w.disk(RUNNING);
        later.booted.boot_time = when() + time::Duration::hours(1);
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
    // And the read-back sits between the writes and the labels.
    let at = |name: &str| d.log.iter().position(|n| n == name).unwrap();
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
    d.put_record(
        &Record {
            version: v("2026.9.0"),
            generation: 1,
            time: when(),
            installed: false,
        }
        .to_bytes(),
    );
    let mut d = w.disk(RUNNING);
    let r = run(&mut d, &w.bundle, &mut Targets::exactly(NEW)).await;
    assert!(matches!(r, Ok(Outcome::Staged(_))), "{r:?}");
}

/// What the other slot may hold. `record`: a record of a write under way exists.
struct Case {
    what: &'static str,
    labels: [&'static str; 3],
    record: bool,
    ok: bool,
}

#[tokio::test]
async fn the_slot_rule_for_every_kind_of_content() {
    let case = |what, labels, record, ok| Case {
        what,
        labels,
        record,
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
        if c.record {
            d.put_record(
                &Record {
                    version: v("2026.2.0"),
                    generation: 1,
                    time: when(),
                    installed: false,
                }
                .to_bytes(),
            );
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
        }
    }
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

#[test]
fn only_root_may_run_it() {
    assert!(matches!(root_only(false), Err(StageError::NotRoot)));
    assert!(root_only(true).is_ok());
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
    let staged = run_ok(&w).await;
    let before_cancel = snapshot(&staged);
    let mut d = w.disk(RUNNING);
    assert_eq!(cancel(&mut d).unwrap(), v(NEW));
    let after = snapshot(&d);
    assert_eq!(after.record, None);
    assert!(!after.esp.keys().any(|n| n.contains(NEW)));
    assert!((4..7).all(|i| after.table[i].label == layout::EMPTY));
    assert_eq!(after.parts[..3], before_cancel.parts[..3]);
    assert_eq!(after.esp[&format!("torngat_{RUNNING}.efi")], RUNNING_UKI);
    assert_eq!(status_of(&d, RUNNING), HostUpdate::None);
    run_again(&w).await;

    // The node started since: the version was tried and not kept, refused.
    let w = World::new(Scenario::Empty);
    run_ok(&w).await;
    let before = snapshot(&w.disk(RUNNING));
    let mut d = w.disk(RUNNING);
    d.booted.boot_time = when() + time::Duration::hours(1);
    assert!(matches!(cancel(&mut d), Err(StageError::CannotCancel(_))));
    assert_eq!(d.changes(), Vec::<&str>::new());
    assert_eq!(snapshot(&d), before);

    // A write that did not finish (an empty slot and a record): refused, nothing changed.
    let w = World::new(Scenario::Empty);
    let d = w.disk(RUNNING);
    d.put_record(
        &Record {
            version: v(NEW),
            generation: 1,
            time: when(),
            installed: false,
        }
        .to_bytes(),
    );
    let before = snapshot(&d);
    let mut d = d;
    assert!(matches!(cancel(&mut d), Err(StageError::CannotCancel(_))));
    assert_eq!(snapshot(&d), before);

    // The record of the version that runs, or of an older one: refused.
    for version in [RUNNING, "2025.9.0"] {
        let w = World::new(Scenario::ReplacesOlder);
        let d = w.disk(RUNNING);
        d.put_record(
            &Record {
                version: v(version),
                generation: 1,
                time: when(),
                installed: false,
            }
            .to_bytes(),
        );
        let before = snapshot(&d);
        let mut d = d;
        assert!(
            matches!(cancel(&mut d), Err(StageError::CannotCancel(_))),
            "{version}"
        );
        assert_eq!(snapshot(&d), before, "{version}");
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
    run_ok(&w).await;
    let mut probe = w.disk(RUNNING);
    cancel(&mut probe).unwrap();
    let total = probe.calls();
    for k in 1..=total {
        for cut in [false, true] {
            let w = World::new(Scenario::ReplacesOlder);
            run_ok(&w).await;
            let before = snapshot(&w.disk(RUNNING));
            let mut d = w.disk(RUNNING);
            if cut {
                d.faults.cut_at = Some(k);
            } else {
                d.faults.fail_at = Some(k);
            }
            cancel(&mut d).unwrap_err();
            let after = snapshot(&d);
            assert_eq!(after.parts[..3], before.parts[..3], "{k}");
            assert_eq!(
                after.esp[&format!("torngat_{RUNNING}.efi")],
                RUNNING_UKI,
                "{k}"
            );
            // No boot image for a slot that was emptied.
            if after.esp.contains_key(&format!("torngat_{NEW}+1.efi")) {
                assert!((4..7).all(|i| after.table[i].label != layout::EMPTY), "{k}");
            }
            // Cancelled, or staged, or an interrupted write that stage runs again.
            run_again(&w).await;
        }
    }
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

#[test]
fn nothing_here_touches_the_tpm() {
    // The code of the stage module (comments and tests left out) names no TPM, key, re-sealing
    // or encrypted-disk tool: the disk stays bound to what it was.
    let sources = [
        include_str!("mod.rs"),
        include_str!("bundle.rs"),
        include_str!("record.rs"),
        include_str!("state.rs"),
        include_str!("system.rs"),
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
    for source in sources {
        let code = source.split("#[cfg(test)]").next().unwrap();
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for word in forbidden {
                assert!(!line.contains(word), "{word} in: {line}");
            }
        }
    }
}
