//! Every check on files signed by `sbsign` and `openssl` (independent implementations of
//! Authenticode and PKCS#7), each refusal by the rule that makes it.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use torngat_hostupdate::cmdline::CmdlineFault;
use torngat_hostupdate::{
    ImageCertificate, Refusal, RootHash, Signed, Slot, Verified, Version, check, uki, verity,
};

fn run_with(
    cert: &ImageCertificate,
    uki: &[u8],
    sig_json: &[u8],
    disk: &Disk,
    names: &Names,
) -> Result<Verified, Refusal> {
    let parts = disk.partitions();
    let sig = partition(sig_json);
    check(&node(cert, &parts), &names.bundle(uki, &sig))
}

fn run(uki: &[u8], sig_json: &[u8]) -> Result<Verified, Refusal> {
    run_with(
        &image_certificate(),
        uki,
        sig_json,
        &Disk::good(),
        &Names::good(),
    )
}

#[test]
fn a_good_bundle_with_base_relocations_passes() {
    // The shape the image build writes: a `.reloc` section and its directory (`make_l2.py`).
    let got = run_with(
        &l2_certificate(),
        L2_UKI,
        L2_VERITY_SIG,
        &Disk::good(),
        &Names::good(),
    )
    .unwrap();
    assert_eq!(got.version(), Version::parse(VERSION).unwrap());
    assert_eq!(got.usrhash(), root_hash());
    assert_eq!((got.target(), got.replaces()), (Slot::B, None));
    // The other certificate does not verify it.
    assert_eq!(
        run(L2_UKI, L2_VERITY_SIG),
        Err(Refusal::UntrustedSigner(Signed::Uki))
    );
}

#[test]
fn a_good_bundle_with_the_signature_padded_inside_dwlength_passes() {
    // The shape of a real image's file (`make_l3.py`): 7 bytes of zero padding in dwLength.
    let got = run_with(
        &l3_certificate(),
        L3_UKI,
        L3_VERITY_SIG,
        &Disk::good(),
        &Names::good(),
    )
    .unwrap();
    assert_eq!(got.version(), Version::parse(VERSION).unwrap());
    assert_eq!(got.usrhash(), root_hash());
}

#[test]
fn a_good_bundle_without_base_relocations_passes() {
    let got = run(UKI, VERITY_SIG).unwrap();
    assert_eq!(got.version(), Version::parse(VERSION).unwrap());
    assert_eq!(got.usrhash(), root_hash());
    assert_eq!(got.target(), Slot::B);
    assert_eq!(got.replaces(), None);
    // The three UUIDs to write: the halves of the root hash, and the signature partition's own.
    let (usr, verity) = root_hash().uuids();
    assert_eq!((got.usr_uuid(), got.verity_uuid()), (usr, verity));
    assert_eq!(got.verity_sig_uuid(), uuid::Uuid::from_bytes([9; 16]));
    // From slot B, the target is A.
    let mut disk = Disk::new(empty(), labels(RUNNING));
    disk.uuids.swap(1, 4);
    disk.uuids.swap(2, 5);
    let got = run_with(&image_certificate(), UKI, VERITY_SIG, &disk, &Names::good());
    assert_eq!(got.map(|v| v.target()), Ok(Slot::A));
}

#[test]
fn verity_signatures_with_attributes_or_without_the_certificate_pass() {
    assert_eq!(
        run(UKI, vector!("l1-verity-sig-attrs.json")).map(|_| ()),
        Ok(())
    );
    assert!(run(UKI, vector!("l1-verity-sig-nocert.json")).is_ok());
}

#[test]
fn each_signed_uki_is_refused_by_its_rule() {
    for (file, want) in [
        (&vector!("l1-uki-unsigned.efi")[..], Refusal::UkiUnsigned),
        (
            vector!("l1-uki-dev-signer.efi"),
            Refusal::DevelopmentSigner(Signed::Uki),
        ),
        (
            vector!("l1-uki-other-signer.efi"),
            Refusal::UntrustedSigner(Signed::Uki),
        ),
        (
            vector!("l1-uki-addcert.efi"),
            Refusal::SignatureCertificates(Signed::Uki),
        ),
        (
            vector!("l1-uki-test-switch.efi"),
            Refusal::Cmdline(CmdlineFault::TestSwitch),
        ),
        (vector!("l1-uki-no-usrhash.efi"), Refusal::UsrhashMissing),
        (vector!("l1-uki-two-usrhash.efi"), Refusal::UsrhashTwice),
        (
            vector!("l1-uki-osrel-version.efi"),
            Refusal::OsrelVersionMismatch,
        ),
        (vector!("l1-uki-pcrpkey.efi"), Refusal::PcrKeyMismatch),
    ] {
        assert_eq!(run(file, VERITY_SIG), Err(want), "{want:?}");
    }
}

#[test]
fn each_verity_signature_is_refused_by_its_rule() {
    for (json, want) in [
        (
            &vector!("l1-verity-sig-dev.json")[..],
            Refusal::DevelopmentSigner(Signed::VeritySig),
        ),
        (
            vector!("l1-verity-sig-other.json"),
            Refusal::UntrustedSigner(Signed::VeritySig),
        ),
        (
            vector!("l1-verity-sig-other-hash.json"),
            Refusal::VerityRootHashMismatch,
        ),
    ] {
        assert_eq!(run(UKI, json), Err(want), "{want:?}");
    }
}

#[test]
fn a_development_node_trusts_its_own_development_key_only() {
    let dev = ImageCertificate::from_pem(DEV_CRT).unwrap();
    assert!(dev.is_development() && !image_certificate().is_development());
    let dev_uki = vector!("l1-uki-dev-signer.efi");
    assert_eq!(uki::check(dev_uki, &dev, PCR, VERSION), Ok(root_hash()));
    assert_eq!(
        uki::check(UKI, &dev, PCR, VERSION),
        Err(Refusal::UntrustedSigner(Signed::Uki))
    );
    let sig = partition(vector!("l1-verity-sig-dev.json"));
    assert_eq!(verity::check(&sig, &dev, &root_hash()), Ok(()));
    let sig = partition(VERITY_SIG);
    assert_eq!(
        verity::check(&sig, &dev, &root_hash()),
        Err(Refusal::UntrustedSigner(Signed::VeritySig))
    );
}

#[test]
fn the_layout_is_read_from_the_signed_osrel() {
    // The older vectors (signed by their own certificate) have no TORNGAT_LAYOUT line.
    let old_cert = ImageCertificate::from_pem(vector!("image.crt")).unwrap();
    let old_sig = vector!("verity-sig.json");
    assert_eq!(
        run_with(
            &old_cert,
            vector!("uki.efi"),
            old_sig,
            &Disk::good(),
            &Names::good()
        ),
        Err(Refusal::OsrelNoLayout)
    );
    for (file, want) in [
        (
            &vector!("l1-uki-layout-2.efi")[..],
            Refusal::LayoutUnsupported,
        ),
        // Not bare.
        (
            vector!("l1-uki-layout-quoted.efi"),
            Refusal::LayoutUnsupported,
        ),
        (
            vector!("l1-uki-layout-twice.efi"),
            Refusal::OsrelLayoutTwice,
        ),
    ] {
        assert_eq!(run(file, VERITY_SIG), Err(want), "{want:?}");
        assert_eq!(
            uki::check(file, &image_certificate(), PCR, VERSION),
            Err(want)
        );
    }
    assert_eq!(run(UKI, VERITY_SIG).map(|_| ()), Ok(()));
}

#[test]
fn the_command_line_mode_is_the_nodes_not_the_bundles() {
    let dev = ImageCertificate::from_pem(DEV_CRT).unwrap();
    let release = image_certificate();
    let (switch, switch_sig) = (
        vector!("l1-uki-dev-test-switch.efi"),
        vector!("l1-verity-sig-dev.json"),
    );
    let disk = Disk::good();
    let on = |cert: &ImageCertificate, uki: &[u8], sig: &[u8]| {
        run_with(cert, uki, sig, &disk, &Names::good()).map(|_| ())
    };
    // A development node accepts a torngat.test. switch in a development-signed bundle.
    assert_eq!(on(&dev, switch, switch_sig), Ok(()));
    assert_eq!(uki::check(switch, &dev, PCR, VERSION), Ok(root_hash()));
    // A release node refuses that bundle: its signer is a development one.
    assert_eq!(
        on(&release, switch, switch_sig),
        Err(Refusal::DevelopmentSigner(Signed::Uki))
    );
    // The same switch under the release node's own signature: the release rules refuse it.
    assert_eq!(
        on(&release, vector!("l1-uki-test-switch.efi"), VERITY_SIG),
        Err(Refusal::Cmdline(CmdlineFault::TestSwitch))
    );
    // A development node trusts only its own development key, switch or not.
    assert_eq!(
        on(&dev, vector!("l1-uki-test-switch.efi"), VERITY_SIG),
        Err(Refusal::UntrustedSigner(Signed::Uki))
    );
    // A development-signed bundle without a switch is still refused by a release node.
    assert_eq!(
        on(
            &release,
            vector!("l1-uki-dev-signer.efi"),
            vector!("l1-verity-sig-dev.json")
        ),
        Err(Refusal::DevelopmentSigner(Signed::Uki))
    );
    // The development rules relax the switch only: the other rules apply.
    assert_eq!(
        on(
            &dev,
            vector!("l1-uki-dev-signer.efi"),
            vector!("l1-verity-sig-dev.json")
        ),
        Ok(())
    );
}

#[test]
fn versions_and_names() {
    let cert = image_certificate();
    let at = |running: &str| {
        // The booted slot is labelled with the running version, whichever it is.
        let disk = Disk::new(labels(running), empty());
        let parts = disk.partitions();
        let sig = partition(VERITY_SIG);
        let names = Names::good();
        let mut node = node(&cert, &parts);
        node.running_version = running;
        check(&node, &names.bundle(UKI, &sig)).map(|_| ())
    };
    assert_eq!(at("2026.1.99"), Ok(()));
    assert_eq!(at(VERSION), Err(Refusal::VersionNotNewer));
    assert_eq!(at("2026.3.0"), Err(Refusal::VersionNotNewer));
    assert_eq!(at("2026.1.0-dev"), Err(Refusal::RunningVersionMalformed));

    let with_names = |names: &Names| run_with(&cert, UKI, VERITY_SIG, &Disk::good(), names);
    // A bundle whose names say another version than the UKI's IMAGE_VERSION.
    let other = Names::new("2026.3.0", &root_hash());
    assert_eq!(with_names(&other), Err(Refusal::OsrelVersionMismatch));
    let mut mixed = Names::good();
    mixed.verity_sig = Names::new("2026.3.0", &root_hash()).verity_sig;
    assert_eq!(with_names(&mixed), Err(Refusal::FileVersionsDiffer));
    let mut malformed = Names::good();
    malformed.usr = malformed.usr.replace(".raw", ".raw.xz");
    assert_eq!(with_names(&malformed), Err(Refusal::FileNameMalformed));
    // Partition files whose UUIDs are not the halves of the signed root hash.
    let mut swapped = Names::good();
    let (usr, verity) = root_hash().uuids();
    swapped.usr = format!("torngat_{VERSION}.usr-x86-64.{}.raw", verity.simple());
    swapped.verity = format!("torngat_{VERSION}.usr-x86-64-verity.{}.raw", usr.simple());
    assert_eq!(with_names(&swapped), Err(Refusal::PartitionUuidMismatch));
}

#[test]
fn the_nil_and_all_ones_uuids_are_refused_in_every_file_name() {
    let cert = image_certificate();
    let (usr, verity) = root_hash().uuids();
    for reserved in [uuid::Uuid::nil(), uuid::Uuid::max()] {
        let r = reserved.simple().to_string();
        let mut names = [Names::good(), Names::good(), Names::good()];
        names[0].usr = names[0].usr.replace(&usr.simple().to_string(), &r);
        names[1].verity = names[1].verity.replace(&verity.simple().to_string(), &r);
        names[2].verity_sig = names[2]
            .verity_sig
            .replace(&uuid::Uuid::from_bytes([9; 16]).simple().to_string(), &r);
        for names in names {
            assert_eq!(
                run_with(&cert, UKI, VERITY_SIG, &Disk::good(), &names),
                Err(Refusal::PartitionUuidReserved)
            );
        }
    }
}

#[test]
fn the_signature_partition_uuid_must_be_its_own() {
    let cert = image_certificate();
    let (usr, verity) = root_hash().uuids();
    let with = |uuid: uuid::Uuid, disk: &Disk| {
        let mut names = Names::good();
        names.verity_sig = format!(
            "torngat_{VERSION}.usr-x86-64-verity-sig.{}.raw",
            uuid.simple()
        );
        run_with(&cert, UKI, VERITY_SIG, disk, &names).map(|_| ())
    };
    let disk = Disk::good();
    assert_eq!(with(uuid::Uuid::from_bytes([9; 16]), &disk), Ok(()));
    // The new data or hash partition's UUID.
    assert_eq!(with(usr, &disk), Err(Refusal::VeritySigUuidNotFresh));
    assert_eq!(with(verity, &disk), Err(Refusal::VeritySigUuidNotFresh));
    // The UUID of any partition on the disk.
    for i in 0..8 {
        assert_eq!(
            with(disk.uuids[i], &disk),
            Err(Refusal::VeritySigUuidNotFresh),
            "partition {i}"
        );
    }
}

#[test]
fn the_disk_must_be_layout_1() {
    let cert = image_certificate();
    let on =
        |disk: &Disk| run_with(&cert, UKI, VERITY_SIG, disk, &Names::good()).map(|v| v.target());
    assert_eq!(on(&Disk::good()), Ok(Slot::B));
    // The booted slot is labelled with the bundle's version.
    assert_eq!(
        on(&Disk::new(labels(VERSION), empty())),
        Err(Refusal::VersionInOtherSlot)
    );
    // Neither slot has the booted root hash's UUIDs.
    let mut d = Disk::good();
    d.uuids[2] = uuid::Uuid::from_bytes([3; 16]);
    assert_eq!(on(&d), Err(Refusal::BootedSlotNotFound));
    let mut d = Disk::good();
    d.uuids[6] = d.uuids[0];
    assert_eq!(on(&d), Err(Refusal::DiskPartitionUuidTwice));
    // Shapes that are not layout 1 (the labels of the booted slot are part of it).
    for change in [
        (|d: &mut Disk| d.sizes[0] -= 512) as fn(&mut Disk),
        |d| d.sizes[1] += 1 << 20,
        |d| d.sizes[6] = 32 * 1024,
        |d| d.sizes[3] = 32 * 1024,
        |d| d.types.swap(1, 2),
        |d| d.types[7] = d.types[1],
        |d| d.types[0] = d.types[7],
        |d| d.labels[1] = "torngat_2026.1.0_hash".into(),
        |d| d.labels[2] = "torngat_2026.1.1_verity_sig".into(),
        |d| d.labels[0] = "torngat_".into(),
        |d| d.labels[1] = "_empty".into(),
    ] {
        let mut d = Disk::good();
        change(&mut d);
        assert_eq!(on(&d), Err(Refusal::DiskNotLayout1));
    }
    // Seven partitions (an image never booted) or nine.
    let disk = Disk::good();
    let parts = disk.partitions();
    let sig = partition(VERITY_SIG);
    let names = Names::good();
    for parts in [&parts[..7], &[&parts[..], &parts[7..]].concat()[..]] {
        assert_eq!(
            check(&node(&cert, parts), &names.bundle(UKI, &sig)),
            Err(Refusal::DiskNotLayout1)
        );
    }
}

/// `disk` with the node booted from slot B: slots swap their UUIDs.
fn booted_from_b(mut disk: Disk) -> Disk {
    disk.uuids.swap(1, 4);
    disk.uuids.swap(2, 5);
    disk
}

#[test]
fn the_target_slot_is_empty_or_holds_one_complete_image_of_another_version() {
    let cert = image_certificate();
    let on = |disk: &Disk| {
        run_with(&cert, UKI, VERITY_SIG, disk, &Names::good()).map(|v| (v.target(), v.replaces()))
    };
    let older = Version::parse("2025.9.0");
    // Empty: nothing to replace.
    assert_eq!(on(&Disk::good()), Ok((Slot::B, None)));
    // One older version: its three labels, which the caller must replace.
    assert_eq!(
        on(&Disk::new(labels(RUNNING), labels("2025.9.0"))),
        Ok((Slot::B, older))
    );
    // Newer than the bundle's, too (an image whose trial boot failed must be replaceable): only
    // the new and the running versions are refused.
    assert_eq!(
        on(&Disk::new(labels(RUNNING), labels("2027.1.0"))),
        Ok((Slot::B, Version::parse("2027.1.0")))
    );
    // From slot B the target is A, the same way.
    assert_eq!(
        on(&booted_from_b(Disk::new(
            labels("2025.9.0"),
            labels(RUNNING)
        ))),
        Ok((Slot::A, older))
    );
    assert_eq!(
        on(&booted_from_b(Disk::new(empty(), labels(RUNNING)))),
        Ok((Slot::A, None))
    );
}

#[test]
fn each_target_slot_refusal() {
    let cert = image_certificate();
    let on = |disk: &Disk| {
        run_with(&cert, UKI, VERITY_SIG, disk, &Names::good()).map(|v| (v.target(), v.replaces()))
    };
    let older = labels("2025.9.0");
    let with_target = |change: fn(&mut Disk)| {
        let mut d = Disk::new(labels(RUNNING), older.clone());
        change(&mut d);
        d
    };
    // Mixed or malformed labels, whichever partition and slot: the target is neither empty nor
    // one complete version.
    for (what, change) in [
        (
            "two versions",
            (|d: &mut Disk| d.labels[4] = "torngat_2025.9.1_verity".into()) as fn(&mut Disk),
        ),
        ("two versions, signature", |d| {
            d.labels[5] = "torngat_2025.8.0_verity_sig".into()
        }),
        ("data of another", |d| {
            d.labels[3] = "torngat_2025.8.0".into()
        }),
        ("hash empty", |d| d.labels[4] = "_empty".into()),
        ("data empty", |d| d.labels[3] = "_empty".into()),
        ("signature empty", |d| d.labels[5] = "_empty".into()),
        ("empty but one labelled", |d| {
            d.labels[3] = "_empty".into();
            d.labels[4] = "_empty".into();
            d.labels[5] = "torngat_2025.9.0_verity_sig".into();
        }),
        ("not this layout's form", |d| {
            d.labels[4] = "torngat_2025.9.0_hash".into()
        }),
        ("suffix on the data label", |d| {
            d.labels[3] = "torngat_2025.9.0_x".into()
        }),
        ("wrong case", |d| d.labels[3] = "_Empty".into()),
        ("no version", |d| {
            d.labels = [
                d.labels[0].clone(),
                d.labels[1].clone(),
                d.labels[2].clone(),
                "torngat_".into(),
                "torngat__verity".into(),
                "torngat__verity_sig".into(),
            ]
        }),
        ("not a version", |d| {
            d.labels[3] = "torngat_x".into();
            d.labels[4] = "torngat_x_verity".into();
            d.labels[5] = "torngat_x_verity_sig".into();
        }),
        ("a version in another form", |d| {
            d.labels[3] = "torngat_2025.09.0".into();
            d.labels[4] = "torngat_2025.09.0_verity".into();
            d.labels[5] = "torngat_2025.09.0_verity_sig".into();
        }),
    ] {
        assert_eq!(
            on(&with_target(change)),
            Err(Refusal::TargetSlotLabels),
            "{what}"
        );
        // The same with the node booted from B and the target A.
        let mut d = with_target(change);
        d.labels.rotate_left(3);
        assert_eq!(
            on(&booted_from_b(d)),
            Err(Refusal::TargetSlotLabels),
            "{what}, A"
        );
    }
    // The target holds the new version, or the running one.
    assert_eq!(
        on(&Disk::new(labels(RUNNING), labels(VERSION))),
        Err(Refusal::TargetSlotHoldsNewVersion)
    );
    assert_eq!(
        on(&Disk::new(labels(RUNNING), labels(RUNNING))),
        Err(Refusal::TargetSlotHoldsRunningVersion)
    );
    assert_eq!(
        on(&booted_from_b(Disk::new(labels(VERSION), labels(RUNNING)))),
        Err(Refusal::TargetSlotHoldsNewVersion)
    );
    // The booted slot holds the new version (whatever the target holds).
    for target in [empty(), older.clone()] {
        assert_eq!(
            on(&Disk::new(labels(VERSION), target)),
            Err(Refusal::VersionInOtherSlot)
        );
    }
    // A booted slot that is not one complete version or empty is not layout 1.
    let mut d = Disk::new(labels(RUNNING), older);
    d.labels[1] = "torngat_2026.1.0_hash".into();
    assert_eq!(on(&d), Err(Refusal::DiskNotLayout1));
    // A UUID of the new root hash on any other partition of the disk, in either slot, with an
    // empty target or a labelled one.
    let (usr, verity) = root_hash().uuids();
    for target in [empty(), labels("2025.9.0")] {
        for i in [0, 3, 4, 5, 6, 7] {
            for half in [usr, verity] {
                let mut d = Disk::new(labels(RUNNING), target.clone());
                d.uuids[i] = half;
                assert_eq!(on(&d), Err(Refusal::RootHashOnDisk), "partition {i}");
            }
        }
    }
}

#[test]
fn the_booted_slot_is_labelled_with_the_running_version() {
    let cert = image_certificate();
    let on = |disk: &Disk| {
        run_with(&cert, UKI, VERITY_SIG, disk, &Names::good()).map(|v| (v.target(), v.replaces()))
    };
    let mixed = |a: [&str; 3]| a.map(String::from);
    for target in [empty(), labels("2025.9.0"), labels("2027.1.0")] {
        // Booted slot all `_empty`, another valid version (older, newer), not a version at all.
        for (what, booted_labels) in [
            ("empty", empty()),
            ("older", labels("2025.9.0")),
            ("newer", labels("2027.1.0")),
            ("not a version", labels("x")),
        ] {
            let want = Err(Refusal::BootedSlotNotRunning);
            let disk = Disk::new(booted_labels.clone(), target.clone());
            assert_eq!(on(&disk), want, "{what}");
            // Booted from B: the same slot labels with the slots swapped.
            let mut d = Disk::new(target.clone(), booted_labels);
            d.uuids.swap(1, 4);
            d.uuids.swap(2, 5);
            assert_eq!(on(&d), want, "{what}, B");
        }
    }
    // Mixed labels in the booted slot are not layout 1 at all.
    for (what, booted_labels) in [
        (
            "running and empty",
            mixed(["torngat_2026.1.0", "_empty", "_empty"]),
        ),
        (
            "empty and running",
            mixed([
                "_empty",
                "torngat_2026.1.0_verity",
                "torngat_2026.1.0_verity_sig",
            ]),
        ),
        (
            "two versions",
            mixed([
                "torngat_2026.1.0",
                "torngat_2025.9.0_verity",
                "torngat_2026.1.0_verity_sig",
            ]),
        ),
    ] {
        let disk = Disk::new(booted_labels, labels("2025.9.0"));
        assert_eq!(on(&disk), Err(Refusal::DiskNotLayout1), "{what}");
    }
    // The running version in the booted slot is accepted, whatever the target holds.
    assert_eq!(
        on(&Disk::new(labels(RUNNING), empty())),
        Ok((Slot::B, None))
    );
    // The bundle's version in the booted slot keeps its own refusal.
    assert_eq!(
        on(&Disk::new(labels(VERSION), empty())),
        Err(Refusal::VersionInOtherSlot)
    );
}

/// `names` with the signature partition file's UUID replaced (each build has its own).
fn names_with_sig_uuid(names: Names, uuid: uuid::Uuid) -> Names {
    let verity_sig = names.verity_sig.replace(
        &uuid::Uuid::from_bytes([9; 16]).simple().to_string(),
        &uuid.simple().to_string(),
    );
    Names {
        verity_sig,
        ..names
    }
}

#[test]
fn three_updates_in_a_row_use_both_slots() {
    let cert = image_certificate();
    // Slot A runs 2026.1.0, slot B is empty: 2026.2.0 goes to B.
    let first_disk = Disk::good();
    let parts = first_disk.partitions();
    let sig = partition(VERITY_SIG);
    let names = Names::good();
    let first = check(&node(&cert, &parts), &names.bundle(UKI, &sig)).unwrap();
    assert_eq!((first.target(), first.replaces()), (Slot::B, None));

    // As the disk is after it, and after the reboot: B holds what was written and is booted, A
    // still holds 2026.1.0. The next release goes to A, replacing 2026.1.0.
    let mut disk = Disk::new(labels(RUNNING), labels(VERSION));
    (disk.uuids[4], disk.uuids[5], disk.uuids[6]) = (
        first.usr_uuid(),
        first.verity_uuid(),
        first.verity_sig_uuid(),
    );
    let uki_v3 = vector!("l1-uki-v3.efi");
    let sig_v3 = partition(vector!("l1-verity-sig-other-hash.json"));
    let hash_v3 = RootHash::from_hex(
        std::str::from_utf8(vector!("l1-other-root-hash.txt"))
            .unwrap()
            .trim_end(),
    )
    .unwrap();
    let names_v3 = names_with_sig_uuid(
        Names::new("2026.3.0", &hash_v3),
        uuid::Uuid::from_bytes([10; 16]),
    );
    let parts = disk.partitions();
    let mut booted_b = node(&cert, &parts);
    booted_b.running_version = VERSION;
    booted_b.booted_usrhash = first.usrhash();
    // 2026.1.0 is still in A: the check accepts it as the target and says it replaces it.
    let second = check(&booted_b, &names_v3.bundle(uki_v3, &sig_v3)).unwrap();
    assert_eq!(second.target(), Slot::A);
    assert_eq!(second.replaces(), Version::parse(RUNNING));
    assert_eq!(second.version(), Version::parse("2026.3.0").unwrap());
    assert_eq!(second.usrhash(), hash_v3);
}

#[test]
fn the_booted_root_hash_comes_from_the_running_command_line() {
    let line = format!("root=/dev/mapper/root usrhash={} panic=30\n", booted());
    assert_eq!(RootHash::from_cmdline(line.as_bytes()), Ok(booted()));
    let two = format!("usrhash={0} rd.usrhash={0}\n", booted());
    assert_eq!(
        RootHash::from_cmdline(two.as_bytes()),
        Err(Refusal::UsrhashTwice)
    );
    assert_eq!(
        RootHash::from_cmdline(b"root=/dev/mapper/root\n"),
        Err(Refusal::UsrhashMissing)
    );
    assert_eq!(
        RootHash::from_cmdline(b"usrhash=\xff\n"),
        Err(Refusal::UsrhashMalformed)
    );
}

#[test]
fn tampered_files_are_refused() {
    // A change to signed content is refused; the PE checksum is not signed (and a few unsigned
    // fields of the signature container can change too: see SECURITY-NOTES).
    let at = |offset: usize| {
        let mut f = UKI.to_vec();
        f[offset] ^= 1;
        run(&f, VERITY_SIG)
    };
    // The signature table entry starts at the security directory's offset (0x80 + 24 + 144).
    let table = u32::from_le_bytes(UKI[0x128..0x12C].try_into().unwrap()) as usize;
    // A byte of .linux (the last section, which ends where the signature starts).
    assert_eq!(at(table - 0x300), Err(Refusal::UkiDigestMismatch));
    // A byte of the headers (DOS stub) and of the section table.
    assert_eq!(at(0x40), Err(Refusal::UkiDigestMismatch));
    assert_eq!(at(0x188 + 8), Err(Refusal::UkiDigestMismatch));
    // The RSA signature itself: the last bytes of the entry, before its padding.
    let length = u32::from_le_bytes(UKI[table..table + 4].try_into().unwrap()) as usize;
    assert_eq!(
        at(table + length - 10),
        Err(Refusal::SignatureInvalid(Signed::Uki))
    );
    // The PE checksum is not part of the Authenticode digest (nor checked by the firmware).
    assert_eq!(at(0x80 + 24 + 64).map(|_| ()), Ok(()));

    let sig = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut json = VERITY_SIG.to_vec();
        change(&mut json);
        run(UKI, &json)
    };
    // A base64 character near the end of the signature: the end of the RSA signature.
    let end = VERITY_SIG.len() - 2 - 20;
    assert_eq!(
        sig(&|j| j[end] = if j[end] == b'A' { b'B' } else { b'A' }),
        Err(Refusal::SignatureInvalid(Signed::VeritySig))
    );
    // The fingerprint (the 64 hex digits after its key) of another certificate.
    let fp = VERITY_SIG
        .windows(26)
        .position(|w| w == b"\"certificateFingerprint\":\"")
        .unwrap()
        + 26;
    assert_eq!(
        sig(&|j| j[fp] = if j[fp] == b'0' { b'1' } else { b'0' }),
        Err(Refusal::VerityFingerprintMismatch)
    );
    // The signed root hash text itself: no longer what was signed.
    assert_eq!(
        sig(&|j| j[13] = if j[13] == b'0' { b'1' } else { b'0' }),
        Err(Refusal::SignatureInvalid(Signed::VeritySig))
    );
}

#[test]
fn the_signature_partition_is_exactly_what_repart_writes() {
    let cert = image_certificate();
    let check = |p: &[u8]| verity::check(p, &cert, &root_hash());
    assert_eq!(check(&partition(VERITY_SIG)), Ok(()));
    let text = std::str::from_utf8(VERITY_SIG).unwrap();
    for bad in [
        text.replacen("{", "{ ", 1),
        text.replacen(",", ", ", 1),
        format!("{text}\n"),
        text.replacen("rootHash", "roothash", 1),
        text.replacen("\"}", "\",\"x\":\"y\"}", 1),
        // 65 hex digits in the root hash.
        text.replacen("{\"rootHash\":\"", "{\"rootHash\":\"0", 1),
        // A JSON escape, and a stray = (not canonical base64).
        text.replacen("\"signature\":\"", "\"signature\":\"\\/", 1),
        text.replacen("\"}", "=\"}", 1),
        // The keys in another order.
        text.replacen("rootHash", "x", 1)
            .replacen("certificateFingerprint", "rootHash", 1)
            .replacen("\"x\"", "\"certificateFingerprint\"", 1),
        String::new(),
    ] {
        assert_eq!(
            check(&partition(bad.as_bytes())),
            Err(Refusal::VeritySigFormat),
            "{bad}"
        );
    }
    // Something after the NULs.
    let mut p = partition(VERITY_SIG);
    p[10_000] = 1;
    assert_eq!(check(&p), Err(Refusal::VeritySigFormat));
    // Exactly 16 KiB.
    let p = partition(VERITY_SIG);
    assert_eq!(check(&p[..p.len() - 1]), Err(Refusal::VeritySigSize));
    assert_eq!(check(&[&p[..], &[0]].concat()), Err(Refusal::VeritySigSize));
}

#[test]
fn image_certificates() {
    use torngat_hostupdate::cert::MAX_CERTIFICATE_SIZE;
    for (pem, want) in [
        (
            &vector!("rsa-2047.crt")[..],
            Err(Refusal::CertificateKeyUnsupported),
        ),
        (vector!("rsa-2048.crt"), Ok(())),
        (vector!("rsa-4096.crt"), Ok(())),
        (
            vector!("rsa-4098.crt"),
            Err(Refusal::CertificateKeyUnsupported),
        ),
        (vector!("ec.crt"), Err(Refusal::CertificateKeyUnsupported)),
        (b"", Err(Refusal::CertificateMalformed)),
        (PCR, Err(Refusal::CertificateMalformed)), // a PUBLIC KEY, not a CERTIFICATE
    ] {
        assert_eq!(ImageCertificate::from_pem(pem).map(|_| ()), want);
    }
    let two = [IMAGE_CRT, DEV_CRT].concat();
    assert_eq!(
        ImageCertificate::from_pem(&two).map(|_| ()),
        Err(Refusal::CertificateMalformed)
    );
    // Text before or after the one block is refused; white space around it is not.
    for (before, after) in [
        (&b"junk\n"[..], &b""[..]),
        (b"", b"junk\n"),
        (b"# note\n", b""),
        (b"", b"-----BEGIN PUBLIC KEY-----\n"),
        (b"x", b"x"),
    ] {
        let pem = [before, IMAGE_CRT, after].concat();
        assert_eq!(
            ImageCertificate::from_pem(&pem).map(|_| ()),
            Err(Refusal::CertificateMalformed),
            "{pem:?}"
        );
    }
    let pem = [&b"\n \t"[..], IMAGE_CRT, b"\n\n "].concat();
    assert!(ImageCertificate::from_pem(&pem).is_ok());
    // The size limit, with the certificate padded by whitespace.
    let mut pem = IMAGE_CRT.to_vec();
    pem.resize(MAX_CERTIFICATE_SIZE, b'\n');
    assert!(ImageCertificate::from_pem(&pem).is_ok());
    pem.push(b'\n');
    assert_eq!(
        ImageCertificate::from_pem(&pem).map(|_| ()),
        Err(Refusal::CertificateMalformed)
    );
    // Debug shows no key material.
    let debug = format!("{:?}", image_certificate());
    assert_eq!(debug, "ImageCertificate { development: false, .. }");
}

#[test]
fn debug_output_carries_no_contents() {
    let cert = image_certificate();
    let disk = Disk::good();
    let parts = disk.partitions();
    let sig = partition(VERITY_SIG);
    let names = Names::good();
    let text = format!("{:?} {:?}", node(&cert, &parts), names.bundle(UKI, &sig));
    // Neither the PCR key nor any part of the files' contents, only lengths and names.
    assert!(
        !text.contains("BEGIN") && !text.contains("MII") && text.len() < 1000,
        "{text}"
    );
    for refusal in [
        Refusal::PcrKeyMismatch,
        Refusal::SignatureInvalid(Signed::Uki),
    ] {
        assert!(format!("{refusal:?} {refusal}").len() < 100);
    }
}

#[test]
fn the_pcr_policy_key_must_be_the_running_one_byte_for_byte() {
    let cert = image_certificate();
    assert_eq!(uki::check(UKI, &cert, PCR, VERSION), Ok(root_hash()));
    assert_eq!(
        uki::check(UKI, &cert, PCR_OTHER, VERSION),
        Err(Refusal::PcrKeyMismatch)
    );
    let trailing = [PCR, b"\n"].concat();
    assert_eq!(
        uki::check(UKI, &cert, &trailing, VERSION),
        Err(Refusal::PcrKeyMismatch)
    );
}

/// What node status shows: the labels of each slot and the slot booted from, with the shape rules
/// of the check, and nothing that is not layout 1.
#[test]
fn slots_say_what_the_labels_say() {
    use torngat_hostupdate::layout::slots;
    use torngat_hostupdate::{SlotImage, Slots};
    let v = |s: &str| SlotImage::Image(Version::parse(s).unwrap());
    let read = |d: &Disk| slots(&d.partitions(), &booted());
    assert_eq!(
        read(&Disk::good()),
        Some(Slots {
            booted: Slot::A,
            a: v(RUNNING),
            b: SlotImage::Empty
        })
    );
    assert_eq!(
        read(&Disk::new(labels(RUNNING), labels(VERSION))).map(|s| s.b),
        Some(v(VERSION))
    );
    // Booted from B: the halves of the booted root hash are B's.
    let mut d = Disk::new(labels(VERSION), labels(RUNNING));
    d.uuids.swap(1, 4);
    d.uuids.swap(2, 5);
    assert_eq!(
        read(&d),
        Some(Slots {
            booted: Slot::B,
            a: v(VERSION),
            b: v(RUNNING)
        })
    );
    // Labels that are not one version's three, or not a version: unknown, never guessed.
    for b in [
        [labels(VERSION)[0].clone(), "_empty".into(), "_empty".into()],
        labels("2026.01.0"),
        labels("x\u{1b}[2J"),
        labels(""),
    ] {
        assert_eq!(
            read(&Disk::new(labels(RUNNING), b.clone())).map(|s| s.b),
            Some(SlotImage::Unknown),
            "{b:?}"
        );
    }
    // Not layout 1, a UUID twice, or no slot booted from: nothing.
    let mut d = Disk::good();
    d.sizes[4] += 1 << 20;
    assert_eq!(read(&d), None);
    let mut d = Disk::good();
    d.uuids[6] = d.uuids[0];
    assert_eq!(read(&d), None);
    let mut d = Disk::good();
    d.uuids[2] = uuid::Uuid::from_bytes([3; 16]);
    assert_eq!(read(&d), None);
    assert_eq!(slots(&Disk::good().partitions()[..7], &booted()), None);
}
