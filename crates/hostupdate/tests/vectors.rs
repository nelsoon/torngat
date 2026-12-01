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
fn a_good_bundle_passes() {
    let got = run(UKI, VERITY_SIG).unwrap();
    assert_eq!(got.version(), Version::parse(VERSION).unwrap());
    assert_eq!(got.usrhash(), root_hash());
    assert_eq!(got.target(), Slot::B);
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
        run(UKI, vector!("verity-sig-attrs.json")).map(|_| ()),
        Ok(())
    );
    assert!(run(UKI, vector!("verity-sig-nocert.json")).is_ok());
}

#[test]
fn each_signed_uki_is_refused_by_its_rule() {
    for (file, want) in [
        (&vector!("uki-unsigned.efi")[..], Refusal::UkiUnsigned),
        (
            vector!("uki-dev-signer.efi"),
            Refusal::DevelopmentSigner(Signed::Uki),
        ),
        (
            vector!("uki-other-signer.efi"),
            Refusal::UntrustedSigner(Signed::Uki),
        ),
        (
            vector!("uki-addcert.efi"),
            Refusal::SignatureCertificates(Signed::Uki),
        ),
        (
            vector!("uki-test-switch.efi"),
            Refusal::Cmdline(CmdlineFault::TestSwitch),
        ),
        (vector!("uki-no-usrhash.efi"), Refusal::UsrhashMissing),
        (vector!("uki-two-usrhash.efi"), Refusal::UsrhashTwice),
        (
            vector!("uki-osrel-version.efi"),
            Refusal::OsrelVersionMismatch,
        ),
        (vector!("uki-pcrpkey.efi"), Refusal::PcrKeyMismatch),
    ] {
        assert_eq!(run(file, VERITY_SIG), Err(want), "{want:?}");
    }
}

#[test]
fn each_verity_signature_is_refused_by_its_rule() {
    for (json, want) in [
        (
            &vector!("verity-sig-dev.json")[..],
            Refusal::DevelopmentSigner(Signed::VeritySig),
        ),
        (
            vector!("verity-sig-other.json"),
            Refusal::UntrustedSigner(Signed::VeritySig),
        ),
        (
            vector!("verity-sig-other-hash.json"),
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
    let dev_uki = vector!("uki-dev-signer.efi");
    assert_eq!(uki::check(dev_uki, &dev, PCR, VERSION), Ok(root_hash()));
    assert_eq!(
        uki::check(UKI, &dev, PCR, VERSION),
        Err(Refusal::UntrustedSigner(Signed::Uki))
    );
    let sig = partition(vector!("verity-sig-dev.json"));
    assert_eq!(verity::check(&sig, &dev, &root_hash()), Ok(()));
    let sig = partition(VERITY_SIG);
    assert_eq!(
        verity::check(&sig, &dev, &root_hash()),
        Err(Refusal::UntrustedSigner(Signed::VeritySig))
    );
}

#[test]
fn versions_and_names() {
    let cert = image_certificate();
    let at = |running: &str| {
        let disk = Disk::good();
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
    let names = Names::good();
    let mut layout2 = names.bundle(UKI, VERITY_SIG);
    layout2.layout = "2";
    let disk = Disk::good();
    let parts = disk.partitions();
    assert_eq!(
        check(&node(&cert, &parts), &layout2),
        Err(Refusal::LayoutUnsupported)
    );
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
    // The UUID of a partition on the disk: the booted slot's, the target's, the ESP's.
    for i in [1, 4, 0] {
        assert_eq!(
            with(disk.uuids[i], &disk),
            Err(Refusal::VeritySigUuidNotFresh),
            "partition {i}"
        );
    }
}

#[test]
fn the_disk_must_be_layout_1_with_an_empty_target() {
    let cert = image_certificate();
    let on =
        |disk: &Disk| run_with(&cert, UKI, VERITY_SIG, disk, &Names::good()).map(|v| v.target());
    assert_eq!(on(&Disk::good()), Ok(Slot::B));
    // The slot not booted from holds a version: the next update needs it emptied first.
    assert_eq!(
        on(&Disk::new(labels(RUNNING), labels("2025.9.0"))),
        Err(Refusal::TargetSlotNotEmpty)
    );
    // The booted slot is labelled with the bundle's version.
    assert_eq!(
        on(&Disk::new(labels(VERSION), empty())),
        Err(Refusal::VersionInOtherSlot)
    );
    // Neither slot has the booted root hash's UUIDs.
    let mut d = Disk::good();
    d.uuids[2] = uuid::Uuid::from_bytes([3; 16]);
    assert_eq!(on(&d), Err(Refusal::BootedSlotNotFound));
    // The new root hash's UUIDs are already on the disk (in the empty slot).
    let mut d = Disk::good();
    d.uuids[4] = root_hash().uuids().0;
    assert_eq!(on(&d), Err(Refusal::RootHashOnDisk));
    let mut d = Disk::good();
    d.uuids[6] = d.uuids[0];
    assert_eq!(on(&d), Err(Refusal::DiskPartitionUuidTwice));
    // Shapes that are not layout 1.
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
        |d| d.labels[4] = "torngat_x_verity".into(),
        |d| d.labels[3] = "_Empty".into(),
        |d| d.labels[0] = "torngat_".into(),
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
