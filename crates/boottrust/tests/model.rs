//! The prediction model on synthetic logs (option-ROM-like authority events around the boot
//! chain's, refused events and inputs), PE signature shapes, and tokens with other keys. The
//! expected PCR 7 of each prediction is the replay of the log the model says the firmware writes.

#![allow(clippy::unwrap_used)]

use sha2::Digest as _;
use torngat_boottrust::Error;
use torngat_boottrust::efivar::{EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, variable_data};
use torngat_boottrust::eventlog::{
    self, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_NO_ACTION, EV_SEPARATOR,
};
use torngat_boottrust::predict::{self, Authority, BootChain, Changes};
use torngat_boottrust::{Guid, pe, policy};

const SIGNER: &[u8] = include_bytes!("fixtures/signer.der");
const EXTRA: &[u8] = include_bytes!("fixtures/extra.der");
const PCR_A: &[u8] = include_bytes!("fixtures/pcr-a.pub.der");
/// Certificates A and B of the spike, from the authority events of the b1 log.
const B1_LOG: &[u8] = include_bytes!("fixtures/eventlog-e2-b1.bin");

const OWNER: Guid = uuid::uuid!("7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90");
const X509: Guid = uuid::uuid!("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");
const EFI_ACTION: u32 = 0x8000_0007;

fn certs_a_b() -> (Vec<u8>, Vec<u8>) {
    let log = eventlog::parse(B1_LOG).unwrap();
    let mut certs = log
        .events()
        .iter()
        .filter(|e| e.event_type == EV_EFI_VARIABLE_AUTHORITY)
        .map(|e| {
            torngat_boottrust::efivar::parse_variable_data(&e.data)
                .unwrap()
                .data[16..]
                .to_vec()
        });
    (certs.next().unwrap(), certs.next().unwrap())
}

fn auth(cert: &[u8]) -> Authority {
    Authority {
        owner: OWNER,
        data: cert.to_vec(),
    }
}

/// An X.509 signature list per certificate.
fn db(certs: &[&[u8]]) -> Vec<u8> {
    certs
        .iter()
        .flat_map(|c| {
            let mut l = X509.to_bytes_le().to_vec();
            l.extend_from_slice(&((28 + 16 + c.len()) as u32).to_le_bytes());
            l.extend_from_slice(&0u32.to_le_bytes());
            l.extend_from_slice(&((16 + c.len()) as u32).to_le_bytes());
            l.extend_from_slice(&OWNER.to_bytes_le());
            l.extend_from_slice(c);
            l
        })
        .collect()
}

/// One PCR 7 event of a synthetic log: its type and data (digest: the SHA-256 of the data).
fn var(guid: Guid, name: &str, data: &[u8]) -> (u32, Vec<u8>) {
    (
        EV_EFI_VARIABLE_DRIVER_CONFIG,
        variable_data(guid, name, data),
    )
}

fn authority(cert: &[u8]) -> (u32, Vec<u8>) {
    let entry = [OWNER.to_bytes_le().as_slice(), cert].concat();
    (
        EV_EFI_VARIABLE_AUTHORITY,
        variable_data(EFI_IMAGE_SECURITY_DATABASE, "db", &entry),
    )
}

/// A log with only a SHA-256 bank and these PCR 7 events.
fn log(events: &[(u32, Vec<u8>)]) -> eventlog::Log {
    let mut spec = b"Spec ID Event03\0".to_vec();
    spec.extend_from_slice(&[0; 8]);
    spec.extend_from_slice(&1u32.to_le_bytes());
    spec.extend_from_slice(&0x000Bu16.to_le_bytes());
    spec.extend_from_slice(&32u16.to_le_bytes());
    spec.push(0);
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
    out.extend_from_slice(&[0; 20]);
    out.extend_from_slice(&(spec.len() as u32).to_le_bytes());
    out.extend_from_slice(&spec);
    for (event_type, data) in events {
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&event_type.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0x000Bu16.to_le_bytes());
        out.extend_from_slice(&sha2::Sha256::digest(data));
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    eventlog::parse(&out).unwrap()
}

/// SecureBoot, PK, KEK, db, dbx, the separator, then `authorities`.
fn boot(db_contents: &[u8], dbx: &[u8], authorities: &[&[u8]]) -> Vec<(u32, Vec<u8>)> {
    let (a, _) = certs_a_b();
    let mut events = vec![
        var(EFI_GLOBAL_VARIABLE, "SecureBoot", &[1]),
        var(EFI_GLOBAL_VARIABLE, "PK", &db(&[&a])),
        var(EFI_GLOBAL_VARIABLE, "KEK", &db(&[&a])),
        var(EFI_IMAGE_SECURITY_DATABASE, "db", db_contents),
        var(EFI_IMAGE_SECURITY_DATABASE, "dbx", dbx),
        (EV_SEPARATOR, vec![0; 4]),
    ];
    events.extend(authorities.iter().map(|c| authority(c)));
    events
}

fn chain(old: &[&[u8]], new: &[&[u8]]) -> Changes {
    Changes {
        boot_chain: Some(BootChain {
            old: old.iter().map(|c| auth(c)).collect(),
            new: new.iter().map(|c| auth(c)).collect(),
        }),
        ..Changes::default()
    }
}

/// Option ROM entries R1 (verified before the boot chain) and R2 (after it) stay where they are.
#[test]
fn option_rom_authorities_stay_in_place() {
    let (a, b) = certs_a_b();
    let (r1, r2) = (SIGNER, EXTRA);
    let all = db(&[&a, &b, r1, r2]);
    let before = log(&boot(&all, &[], &[r1, &a, r2]));
    for (new, after) in [
        (vec![&b[..]], vec![r1, &b[..], r2]),
        (vec![&b[..], &a[..]], vec![r1, &b[..], &a[..], r2]),
        (vec![r1, &b[..]], vec![r1, &b[..], r2]), // R1 was measured earlier: not again
        (vec![&b[..], &b[..]], vec![r1, &b[..], r2]),
    ] {
        let want = log(&boot(&all, &[], &after)).replay(7);
        assert_eq!(predict::pcr7(&before, &chain(&[&a], &new)).unwrap(), want);
    }
    // Two boot chain entries, both replaced in place.
    let before = log(&boot(&all, &[], &[r1, &a, &b, r2]));
    let want = log(&boot(&all, &[], &[r1, &b, r2])).replay(7);
    assert_eq!(
        predict::pcr7(&before, &chain(&[&a, &b], &[&b])).unwrap(),
        want
    );
}

#[test]
fn ambiguous_boot_chains_are_refused() {
    let (a, b) = certs_a_b();
    let (r1, r2) = (SIGNER, EXTRA);
    let all = db(&[&a, &b, r1, r2]);
    let before = log(&boot(&all, &[], &[r1, &a, r2]));
    let inconsistent = |what| Err(Error::Inconsistent(what));
    assert_eq!(
        predict::pcr7(&before, &chain(&[&a], &[r2])),
        inconsistent("a new boot chain entry is measured after it")
    );
    assert_eq!(
        predict::pcr7(&before, &chain(&[&b], &[&a])),
        inconsistent("an old boot chain entry is not logged once")
    );
    assert_eq!(
        predict::pcr7(&before, &chain(&[], &[&a])),
        inconsistent("a boot chain without authorities")
    );
    let split = log(&boot(&all, &[], &[&a, r2, &b]));
    assert_eq!(
        predict::pcr7(&split, &chain(&[&a, &b], &[&b])),
        inconsistent("a kept authority between boot chain entries")
    );
    let both = log(&boot(&all, &[], &[&a, &b]));
    assert_eq!(
        predict::pcr7(&both, &chain(&[&b, &a], &[&b])),
        inconsistent("old boot chain entries out of order")
    );
}

#[test]
fn authorities_must_be_in_db_and_not_in_dbx() {
    let (a, b) = certs_a_b();
    let r1 = SIGNER;
    let all = db(&[&a, &b, r1]);
    let before = log(&boot(&all, &[], &[r1, &a]));
    let inconsistent = |what| Err(Error::Inconsistent(what));
    // A new entry not in db.
    let without_b = db(&[&a, r1]);
    let before_without_b = log(&boot(&without_b, &[], &[r1, &a]));
    assert_eq!(
        predict::pcr7(&before_without_b, &chain(&[&a], &[&b])),
        inconsistent("an authority is not in db")
    );
    // A new db without the option ROM's entry, which stays measured.
    let changes = Changes {
        db: Some(db(&[&a, &b])),
        ..Changes::default()
    };
    assert_eq!(
        predict::pcr7(&before, &changes),
        inconsistent("an authority is not in db")
    );
    // A new dbx revoking the new entry, or the kept one.
    for revoked in [&b[..], r1] {
        let changes = Changes {
            dbx: Some(db(&[revoked])),
            ..chain(&[&a], &[&b])
        };
        assert_eq!(
            predict::pcr7(&before, &changes),
            inconsistent("an authority is revoked by dbx")
        );
    }
    // The same, with the new db and dbx as they would be: accepted.
    let changes = Changes {
        db: Some(db(&[&b, r1])),
        dbx: Some(db(&[&a])),
        ..chain(&[&a], &[&b])
    };
    let want = log(&boot(&db(&[&b, r1]), &db(&[&a]), &[r1, &b])).replay(7);
    assert_eq!(predict::pcr7(&before, &changes).unwrap(), want);
}

#[test]
fn new_variable_contents_must_be_signature_lists() {
    let (a, _) = certs_a_b();
    let all = db(&[&a]);
    let before = log(&boot(&all, &[], &[&a]));
    let efivarfs = [&[0x27, 0, 0, 0][..], &all].concat();
    let mut dot_auth = vec![0xEA, 0x07, 11, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    dot_auth.extend_from_slice(&(24u32 + 4).to_le_bytes());
    dot_auth.extend_from_slice(&[0x00, 0x02, 0xF1, 0x0E]);
    dot_auth.extend_from_slice(&uuid::uuid!("4aafd29d-68df-49ee-8aa9-347d375665a7").to_bytes_le());
    dot_auth.extend_from_slice(&[0x30; 4]);
    dot_auth.extend_from_slice(&all);
    for bad in [efivarfs, dot_auth] {
        let changes = Changes {
            db: Some(bad),
            ..Changes::default()
        };
        assert!(predict::pcr7(&before, &changes).is_err());
    }
    for empty_pk in [Vec::new(), {
        let mut l = X509.to_bytes_le().to_vec();
        l.extend_from_slice(&28u32.to_le_bytes());
        l.extend_from_slice(&[0; 8]);
        l
    }] {
        let changes = Changes {
            pk: Some(empty_pk),
            ..Changes::default()
        };
        assert_eq!(
            predict::pcr7(&before, &changes),
            Err(Error::Inconsistent("a new PK is empty"))
        );
    }
}

#[test]
fn unknown_pcr7_events_are_refused() {
    let (a, _) = certs_a_b();
    let all = db(&[&a]);
    let shim = uuid::uuid!("605dab50-e046-4300-abb6-3dd810dd8b23");
    let with = |at: usize, event: (u32, Vec<u8>)| {
        let mut events = boot(&all, &[], &[&a]);
        events.insert(at, event);
        log(&events)
    };
    let refused = [
        (
            with(0, var(EFI_GLOBAL_VARIABLE, "SecureBoot", &[0])),
            Error::Unsupported("Secure Boot not enabled"),
        ),
        (
            with(6, (EV_SEPARATOR, vec![0, 0, 0, 1])),
            Error::Unsupported("PCR 7 separator other than 00000000"),
        ),
        (
            with(5, var(EFI_GLOBAL_VARIABLE, "MokList", &[])),
            Error::Unsupported("PCR 7 variable event"),
        ),
        (
            with(
                7,
                (
                    EV_EFI_VARIABLE_AUTHORITY,
                    variable_data(shim, "MokListRT", &[1]),
                ),
            ),
            Error::Unsupported("PCR 7 authority event not for db"),
        ),
        (
            with(7, (EFI_ACTION, b"DMA Protection Disabled".to_vec())),
            Error::UnsupportedEvent(EFI_ACTION),
        ),
    ];
    for (log, err) in refused {
        // Refused whether or not anything changes.
        assert_eq!(predict::pcr7(&log, &Changes::default()), Err(err.clone()));
        assert_eq!(predict::pcr7(&log, &chain(&[&a], &[&a])), Err(err));
    }
    // The other allowed variables are carried through.
    let mut events = boot(&all, &[], &[&a]);
    for name in ["DeployedMode", "AuditMode"] {
        events.insert(5, var(EFI_GLOBAL_VARIABLE, name, &[0]));
    }
    for name in ["dbt", "dbr"] {
        events.insert(5, var(EFI_IMAGE_SECURITY_DATABASE, name, &[]));
    }
    let l = log(&events);
    assert_eq!(predict::pcr7(&l, &Changes::default()).unwrap(), l.replay(7));
}

#[test]
fn pe_signer_with_an_extra_certificate_is_the_matched_one() {
    let image = include_bytes!("fixtures/signed-extra-cert.efi");
    assert_eq!(pe::signer(image).unwrap(), Some(SIGNER.to_vec()));
}

#[test]
fn pe_with_two_signatures_is_refused() {
    let image = include_bytes!("fixtures/signed-twice.efi");
    assert_eq!(
        pe::signer(image),
        Err(Error::Unsupported("PE image with more than one signature"))
    );
}

/// A token sealed with an EC public key (systemd allows it) has no key match and no state.
#[test]
fn a_token_with_an_ec_key_matches_no_key() {
    let ec_pem_b64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFeWdWSHBoTGd0MTViUmRwdFFQbmQxRlp5b2dPWQpIdUI5NXVaMHozemNISmltb1JvS282M1hCN3lGMFpHVTEraitnRitvTUY3NFRGL0NvT1k4cmVsc2VnPT0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";
    let json = format!(
        r#"{{"tokens":{{"0":{{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":[7,12,13,15],"tpm2-pcr-bank":"sha256","tpm2-policy-hash":"{}","tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"{ec_pem_b64}"}}}}}}"#,
        "00".repeat(32)
    );
    let tokens = policy::match_slots(json.as_bytes(), &[PCR_A], &[[0; 32]]).unwrap();
    assert_eq!(
        tokens,
        [policy::Token::Slot(policy::Slot {
            token: 0,
            keyslots: vec![1],
            key: None,
            state: None
        })]
    );
}

/// SecureBoot, PK, KEK, db, dbx and the separator are each logged exactly once.
#[test]
fn duplicate_or_missing_key_events_are_refused() {
    let (a, _) = certs_a_b();
    let all = db(&[&a]);
    let once = Err(Error::Inconsistent(
        "PCR 7: SecureBoot, PK, KEK, db, dbx and the separator must each be logged once",
    ));
    for i in 0..6 {
        let base = boot(&all, &[], &[&a]);
        let mut doubled = base.clone();
        doubled.insert(i, base[i].clone());
        assert_eq!(
            predict::pcr7(&log(&doubled), &Changes::default()),
            once,
            "event {i} twice"
        );
        let mut missing = base;
        missing.remove(i);
        assert_eq!(
            predict::pcr7(&log(&missing), &Changes::default()),
            once,
            "event {i} missing"
        );
    }
    // A replaced variable that is not logged is still reported by name.
    let mut no_db = boot(&all, &[], &[&a]);
    no_db.remove(3);
    let changes = Changes {
        db: Some(all),
        ..Changes::default()
    };
    assert_eq!(
        predict::pcr7(&log(&no_db), &changes),
        Err(Error::NoEvent("db"))
    );
}
